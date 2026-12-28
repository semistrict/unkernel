// SPDX-License-Identifier: MIT
// Regression tests for host security hardening across SHM, WASI-exec, JS-exec,
// Commands, Vsock, SMP CPU start, Tailscale IsJailed filter, and WireGuard flood protection.
//
//   node --test test/security.test.ts
import assert from "node:assert/strict";
import test from "node:test";
import { gzipSync } from "node:zlib";
import { ShmDevice, SHM_MAX_EXPORTS, SHM_PAGE_SIZE } from "../js/core/shm.ts";
import { serveWasiProgramsWith } from "../js/core/wasi-exec.ts";
import { Enc, OP_DATA, OP_END, OP_EXIT, OP_MODULE, OP_START, WASI_PROTOCOL_VERSION, WASI_TOKEN_BYTES, type WasiProgramEndpoint } from "../js/core/wasi-program.ts";
import { serveJsProgramsWith } from "../js/core/js-exec.ts";
import { H_ZLIB, JS_CH_DATA, JS_CH_LEN, JS_CH_REP, JS_CH_REQ, JS_PROTOCOL_VERSION, JsEnc, OP_START as JS_OP_START, type JsProgramEndpoint, type JsToWorker } from "../js/core/js-protocol.ts";
import { PacketFilter, parseIp4 } from "../js/core/tailscale/filter.ts";
import { WgDevice } from "../js/core/tailscale/wireguard.ts";
import { randomBytes, x25519Public } from "../js/core/tailscale/crypto.ts";
import { encodeVsockPacket, VsockHost, VSOCK_GUEST_CID, VSOCK_HOST_CID, VSOCK_OP_REQUEST, VSOCK_OP_RST, VSOCK_TYPE_STREAM, type Vsock, type VsockConnection, type VsockListener } from "../js/core/vsock.ts";
import { CommandTable } from "../js/core/commands.ts";
import { encodeTtyFrame } from "../js/core/tty.ts";

// Minimal valid WASI module exporting `_start` and a 1-page memory
function makeMinimalWasiModule(initialPages = 1, marker = 0): Uint8Array {
	// Custom section at end gives distinct SHA-256 while remaining a valid WASI command module
	return Uint8Array.from([
		0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
		1, 4, 1, 0x60, 0, 0, // type 0: () -> ()
		3, 2, 1, 0, // func 0: type 0
		5, 3, 1, 0, initialPages, // memory 0: initial=initialPages
		7, 10, 1, 6, 0x5f, 0x73, 0x74, 0x61, 0x72, 0x74, 0x00, 0, // export "_start"
		10, 4, 1, 2, 0, 0x0b, // code: end
		0, 3, 1, 0x78, marker & 0xff, // custom section "x" with 1-byte marker
	]);
}

function makeFakeVsock() {
	const listeners = new Map<number, (conn: VsockConnection) => void>();
	const vsock: Vsock = {
		guestCid: VSOCK_GUEST_CID,
		stats: { open: 0, accepted: 0, connected: 0, refused: 0, resets: 0, bytesIn: 0, bytesOut: 0, violations: 0 },
		listen(port, onConn) {
			listeners.set(port, onConn!);
			return {
				port,
				accept: () => new Promise(() => {}),
				[Symbol.asyncIterator]: async function* () {},
				close() { listeners.delete(port); },
			} as VsockListener;
		},
		connect() { throw new Error("unused"); },
		onKnock() { return () => {}; },
	};
	function dial(port: number) {
		const toHost = new TransformStream<Uint8Array, Uint8Array>();
		const fromHost = new TransformStream<Uint8Array, Uint8Array>();
		let resolveClosed!: (v: "closed" | "reset") => void;
		const closed = new Promise<"closed" | "reset">((r) => (resolveClosed = r));
		let done = false;
		const end = (how: "closed" | "reset") => {
			if (done) return;
			done = true;
			resolveClosed(how);
			toHost.readable.cancel().catch(() => {});
			fromHost.writable.close().catch(() => {});
		};
		const conn: VsockConnection = {
			localPort: port,
			remotePort: 50000 + Math.floor(Math.random() * 10000),
			readable: toHost.readable,
			writable: fromHost.writable as WritableStream<Uint8Array | string>,
			closed,
			close: () => end("closed"),
			reset: () => end("reset"),
		};
		listeners.get(port)!(conn);
		return {
			writer: toHost.writable.getWriter(),
			reader: fromHost.readable.getReader(),
			closed,
			close: () => end("closed"),
		};
	}
	return { vsock, dial };
}

test("ShmDevice refuses attach when disabled, validates size/pages/bounds, and enforces export and total page caps", () => {
	const mem = new WebAssembly.Memory({ initial: 64 }); // 4 MiB = 1024 pages
	const dv = new DataView(mem.buffer);
	// Write a valid page table at offset 0 pointing to page 1 (4096)
	dv.setUint32(0, 4096, true);
	dv.setUint32(4, 8192, true);

	// Disabled device must ignore attach
	const disabled = new ShmDevice({ enabled: false, memory: () => mem, raise: () => {} });
	const disabledAttach = disabled.imports().wasm_driver_shm_attach as (id: number, f: number, g: number, s: bigint, p: bigint, n: number) => void;
	disabledAttach(1, 1, 1, 4096n, 0n, 1);
	assert.equal(disabled.has(1), false);

	const shm = new ShmDevice({ enabled: true, memory: () => mem, raise: () => {} });
	const imps = shm.imports();
	const attach = imps.wasm_driver_shm_attach as (id: number, f: number, g: number, s: bigint, p: bigint, n: number) => void;
	const detach = imps.wasm_driver_shm_detach as (id: number) => void;

	// Invalid size > pages * 4096 or 0 pages or 0 size must be refused
	attach(1, 1, 1, 8192n, 0n, 1);
	assert.equal(shm.has(1), false, "size > npages * 4096 refused");
	attach(1, 1, 1, 0n, 0n, 1);
	assert.equal(shm.has(1), false, "size == 0 refused");
	attach(1, 1, 1, 4096n, 0n, 0);
	assert.equal(shm.has(1), false, "npages == 0 refused");

	// Out-of-RAM page entry must be refused
	dv.setUint32(16, mem.buffer.byteLength, true);
	attach(2, 1, 1, 4096n, 16n, 1);
	assert.equal(shm.has(2), false, "page address outside guest RAM refused");

	// Enforce SHM_MAX_EXPORTS cap and release on detach
	for (let i = 1; i <= SHM_MAX_EXPORTS; i++) {
		attach(i, 1, 1, BigInt(SHM_PAGE_SIZE), 0n, 1);
		assert.equal(shm.has(i), true);
	}
	attach(SHM_MAX_EXPORTS + 1, 1, 1, BigInt(SHM_PAGE_SIZE), 0n, 1);
	assert.equal(shm.has(SHM_MAX_EXPORTS + 1), false, "exceeding SHM_MAX_EXPORTS refused");
	detach(1);
	attach(SHM_MAX_EXPORTS + 1, 1, 1, BigInt(SHM_PAGE_SIZE), 0n, 1);
	assert.equal(shm.has(SHM_MAX_EXPORTS + 1), true, "slot freed after detach");
});

test("wasi-exec rejects excessive START argc/envc/preopens and never trusts guest identity cache without bytes", async () => {
	const { vsock, dial } = makeFakeVsock();
	const spawned: Array<{ module: WebAssembly.Module }> = [];
	const srv = serveWasiProgramsWith(vsock, {
		sharedMemory: false,
		maxPrograms: 1,
		maxThreads: 2,
		maxTotalMemoryBytes: 4 * 65536, // 4 pages max
		spawn: (): WasiProgramEndpoint => {
			let h: { message(m: any): void; error(e: unknown): void; exit(): void } | undefined;
			return {
				post(m) {
					if (m.t === "start") spawned.push({ module: m.module });
				},
				listen(handlers) { h = handlers; },
				terminate() { h?.exit(); },
			};
		},
	});
	try {
		// 1) Excessive argc in START frame -> rejected cleanly without OOM
		{
			const d = dial(1021);
			const enc = new Enc()
				.u32(WASI_PROTOCOL_VERSION)
				.u32(100_000) // argc > MAX_ARGC
				.u32(0)
				.u32(0)
				.bytes(new Uint8Array(40)) // identity
				.u64(0n) // flags
				.u64(0n).u64(0n); // clocks
			await d.writer.write(enc.frame(OP_START));
			const res = await d.reader.read();
			assert.ok(res.value);
			const dv = new DataView(res.value.buffer, res.value.byteOffset);
			assert.equal(dv.getUint32(0, true), OP_EXIT);
			assert.equal(dv.getUint32(8, true), 126);
			d.close();
		}

		// 2) Two programs claiming identical stat identity with DIFFERENT Wasm bytes must both be asked for bytes (OP_MODULE need=1)
		const modA = makeMinimalWasiModule(1, 0xaa);
		const modB = makeMinimalWasiModule(1, 0xbb);
		assert.equal(modA.length, modB.length);
		const sharedId = new Uint8Array(40);
		new DataView(sharedId.buffer).setBigUint64(0, BigInt(modA.length), true);
		sharedId.set([1, 2, 3, 4], 8); // same dev/ino/mtime

		const runOne = async (bytes: Uint8Array, holdOpen = false) => {
			const d = dial(1021);
			const startFrame = new Enc()
				.u32(WASI_PROTOCOL_VERSION)
				.u32(1).u32(0).u32(0)
				.bytes(sharedId)
				.u64(0n) // settled!
				.u64(0n).u64(0n)
				.bytes(new TextEncoder().encode("p")) // will fail unless prefixed
			;
			void startFrame;
			const startEnc = new Enc()
				.u32(WASI_PROTOCOL_VERSION)
				.u32(1).u32(0).u32(0)
				.bytes(sharedId)
				.u64(0n)
				.u64(0n).u64(0n)
				.u32(1).bytes(new Uint8Array([0x70]));
			await d.writer.write(startEnc.frame(OP_START));
			const modReq = await d.reader.read();
			assert.ok(modReq.value);
			const dv = new DataView(modReq.value.buffer, modReq.value.byteOffset);
			assert.equal(dv.getUint32(0, true), OP_MODULE);
			assert.equal(dv.getUint32(8, true), 1, "host MUST demand bytes (need=1) even for identical stat identity");
			assert.equal(dv.getUint32(4, true), 4 + WASI_TOKEN_BYTES);
			await d.writer.write(new Enc().bytes(bytes).frame(OP_DATA));
			await d.writer.write(new Enc().bytes(sharedId).u64(0n).frame(OP_END));
			await new Promise((r) => setTimeout(r, 30));
			if (!holdOpen) d.close();
			return d;
		};

		const d1 = await runOne(modA, true);
		assert.equal(spawned.length, 1);
		// While d1 is still running, maxPrograms=1 must reject a second concurrent program
		{
			const d2 = dial(1021);
			const startEnc = new Enc()
				.u32(WASI_PROTOCOL_VERSION)
				.u32(1).u32(0).u32(0)
				.bytes(sharedId)
				.u64(0n)
				.u64(0n).u64(0n)
				.u32(1).bytes(new Uint8Array([0x70]));
			await d2.writer.write(startEnc.frame(OP_START));
			const rep = await d2.reader.read();
			assert.ok(rep.value);
			const dv = new DataView(rep.value.buffer, rep.value.byteOffset);
			assert.equal(dv.getUint32(0, true), OP_EXIT);
			assert.equal(dv.getUint32(8, true), 126);
			d2.close();
		}
		d1.close();
		await new Promise((r) => setTimeout(r, 30));

		// Now run modB with the EXACT SAME stat identity: must still demand bytes and compile a distinct module!
		const d3 = await runOne(modB, false);
		assert.equal(spawned.length, 2);
		assert.notEqual(spawned[0]!.module, spawned[1]!.module, "different bytes with same stat identity must not reuse poisoned module");
		d3.close();
		await new Promise((r) => setTimeout(r, 30));

		// 3) Module declaring memory exceeding maxTotalMemoryBytes (4 pages) must be rejected
		const bigMod = makeMinimalWasiModule(8, 0xcc);
		const bigId = new Uint8Array(40);
		new DataView(bigId.buffer).setBigUint64(0, BigInt(bigMod.length), true);
		const dBig = dial(1021);
		await dBig.writer.write(new Enc()
			.u32(WASI_PROTOCOL_VERSION)
			.u32(1).u32(0).u32(0)
			.bytes(bigId).u64(0n).u64(0n).u64(0n)
			.u32(1).bytes(new Uint8Array([0x70])).frame(OP_START));
		await dBig.reader.read(); // OP_MODULE
		await dBig.writer.write(new Enc().bytes(bigMod).frame(OP_DATA));
		await dBig.writer.write(new Enc().bytes(bigId).u64(0n).frame(OP_END));
		const exitFrame = await dBig.reader.read();
		assert.ok(exitFrame.value);
		const edv = new DataView(exitFrame.value.buffer, exitFrame.value.byteOffset);
		assert.equal(edv.getUint32(0, true), OP_EXIT);
		assert.equal(edv.getUint32(8, true), 126);
		dBig.close();
	} finally {
		srv.close();
	}
});

test("js-exec runHostZlib rejects gzip decompression bomb exceeding MAX_ZLIB_OUTPUT", async () => {
	const { vsock, dial } = makeFakeVsock();
	let workerStart!: Extract<JsToWorker, { t: "start" }>;
	let gotStart!: () => void;
	const started = new Promise<void>((r) => (gotStart = r));
	const srv = serveJsProgramsWith(vsock, {
		idleWorkers: 0,
		spawn: (): JsProgramEndpoint => ({
			post(m) {
				if (m.t === "start") {
					workerStart = m;
					gotStart();
				}
			},
			listen() {},
			terminate() {},
		}),
	});
	try {
		const d = dial(1023);
		const start = new JsEnc()
			.u32(JS_PROTOCOL_VERSION).u32(0)
			.u32(2).u32(1).u32(0).u32(0).u32(0).u32(0)
			.u32(0).u16(24).u16(80).u64(0n).u64(0n)
			.str("/").str("/bin/node")
			.u32(1).str("node")
			.u32(0)
			.frame(JS_OP_START);
		await d.writer.write(start);
		await started;

		// Build a 40 MiB all-zero payload compressed to ~40 KiB (exceeds 32 MiB MAX_ZLIB_OUTPUT)
		const bomb = gzipSync(new Uint8Array(40 << 20));
		const ch = workerStart.channel;
		const ctl = new Int32Array(ch, 0, JS_CH_DATA / 4);
		const reqLen = 8 + 4 + bomb.length;
		const dv = new DataView(ch, JS_CH_DATA, reqLen);
		dv.setUint32(0, H_ZLIB, true);
		dv.setUint32(4, 4 + bomb.length, true);
		dv.setUint32(8, 1, true); // mode: gzip (0 << 1) | decompress (1)
		new Uint8Array(ch, JS_CH_DATA + 12, bomb.length).set(bomb);
		Atomics.store(ctl, JS_CH_LEN, reqLen);
		Atomics.store(ctl, JS_CH_REQ, 1);
		Atomics.notify(ctl, JS_CH_REQ);

		// Wait for host reply
		for (let i = 0; i < 200 && Atomics.load(ctl, JS_CH_REP) !== 1; i++) {
			await new Promise((r) => setTimeout(r, 10));
		}
		assert.equal(Atomics.load(ctl, JS_CH_REP), 1);
		const err = new DataView(ch, JS_CH_DATA, 4).getInt32(0, true);
		assert.equal(err, 27, "gzip bomb must fail with EFBIG (27)");
		d.close();
	} finally {
		srv.close();
	}
});

test("CommandTable rejects excessive guest ARG frames without unbounded buffering", async () => {
	const { vsock, dial } = makeFakeVsock();
	const table = new CommandTable(vsock, () => {});
	let ran = false;
	table.addAll([["echo", () => { ran = true; return "ok"; }]]);
	const d = dial(1020);
	const arg = encodeTtyFrame(10, new TextEncoder().encode("echo"));
	const replyP = d.reader.read();
	for (let i = 0; i < 1030; i++) {
		const w = d.writer.write(arg).catch(() => {});
		if (i === 1024) break;
		await w;
	}
	const reply = await replyP;
	assert.ok(reply.value);
	assert.equal(reply.value[0], 5, "CMD_ERROR frame sent on arg cap");
	assert.equal(ran, false);
	table.shutdown();
	d.close();
});

test("VsockHost caps concurrent connections at VSOCK_MAX_CONNS", () => {
	const sent: Uint8Array[] = [];
	const host = new VsockHost({ send: (p) => sent.push(p) });
	host.listen(9000, () => {});
	const req = (srcPort: number) => encodeVsockPacket({
		srcCid: VSOCK_GUEST_CID, dstCid: VSOCK_HOST_CID, srcPort, dstPort: 9000,
		type: VSOCK_TYPE_STREAM, op: VSOCK_OP_REQUEST, flags: 0, bufAlloc: 65536, fwdCnt: 0,
	});
	for (let p = 1; p <= 1024; p++) host.receive(req(p));
	assert.equal(host.stats.open, 1024);
	sent.length = 0;
	host.receive(req(1025));
	assert.equal(host.stats.open, 1024, "1025th connection refused");
	assert.equal(sent.length, 1);
	assert.equal(new DataView(sent[0]!.buffer).getUint16(30, true), VSOCK_OP_RST);
	host.shutdown();
});

test("Tailscale PacketFilter enforces IsJailed: drops unsolicited inbound, allows replies to outbound flows", () => {
	const selfIp = parseIp4("100.64.0.2")!;
	const peerIp = parseIp4("100.64.0.9")!;
	// Permissive rule that would normally allow everything from peerIp
	const filter = new PacketFilter([{ SrcIPs: ["*"], DstPorts: [{ IP: "*", Ports: { First: 0, Last: 65535 } }] }], [selfIp]);

	const makeIp = (proto: number, src: number, dst: number, l4: Uint8Array) => {
		const b = new Uint8Array(20 + l4.length);
		const dv = new DataView(b.buffer);
		b[0] = 0x45;
		dv.setUint16(2, b.length);
		b[9] = proto;
		dv.setUint32(12, src);
		dv.setUint32(16, dst);
		b.set(l4, 20);
		return b;
	};
	const tcpHdr = (sport: number, dport: number, flags: number) => {
		const h = new Uint8Array(20);
		const dv = new DataView(h.buffer);
		dv.setUint16(0, sport);
		dv.setUint16(2, dport);
		h[12] = 0x50;
		h[13] = flags;
		return h;
	};
	const udpHdr = (sport: number, dport: number) => {
		const h = new Uint8Array(8);
		const dv = new DataView(h.buffer);
		dv.setUint16(0, sport);
		dv.setUint16(2, dport);
		dv.setUint16(4, 8);
		return h;
	};
	const icmpHdr = (type: number, id: number) => {
		const h = new Uint8Array(8);
		const dv = new DataView(h.buffer);
		h[0] = type;
		dv.setUint16(4, id);
		return h;
	};

	// Non-jailed peer can initiate TCP SYN, UDP, ICMP echo request under the permissive rule
	assert.equal(filter.allowIn(makeIp(6, peerIp, selfIp, tcpHdr(40000, 22, 0x02)), false), true);
	assert.equal(filter.allowIn(makeIp(17, peerIp, selfIp, udpHdr(40000, 53)), false), true);
	assert.equal(filter.allowIn(makeIp(1, peerIp, selfIp, icmpHdr(8, 1)), false), true);

	// Jailed peer CANNOT initiate unsolicited TCP SYN, TCP ACK, UDP, or ICMP echo request
	assert.equal(filter.allowIn(makeIp(6, peerIp, selfIp, tcpHdr(40000, 22, 0x02)), true), false);
	assert.equal(filter.allowIn(makeIp(6, peerIp, selfIp, tcpHdr(40000, 22, 0x10)), true), false);
	assert.equal(filter.allowIn(makeIp(17, peerIp, selfIp, udpHdr(40000, 53)), true), false);
	assert.equal(filter.allowIn(makeIp(1, peerIp, selfIp, icmpHdr(8, 1)), true), false);
	assert.equal(filter.allowIn(makeIp(1, peerIp, selfIp, icmpHdr(0, 99)), true), false);

	// Once we send outbound TCP/UDP/ICMP to the jailed peer, matching replies are allowed
	filter.noteOutbound(makeIp(6, selfIp, peerIp, tcpHdr(51000, 443, 0x02)));
	assert.equal(filter.allowIn(makeIp(6, peerIp, selfIp, tcpHdr(443, 51000, 0x12)), true), true, "TCP SYN-ACK reply passes");
	assert.equal(filter.allowIn(makeIp(6, peerIp, selfIp, tcpHdr(443, 51000, 0x02)), true), false, "bare SYN on same tuple still blocked");

	filter.noteOutbound(makeIp(17, selfIp, peerIp, udpHdr(52000, 5353)));
	assert.equal(filter.allowIn(makeIp(17, peerIp, selfIp, udpHdr(5353, 52000)), true), true, "UDP reply passes");

	filter.noteOutbound(makeIp(1, selfIp, peerIp, icmpHdr(8, 42)));
	assert.equal(filter.allowIn(makeIp(1, peerIp, selfIp, icmpHdr(0, 42)), true), true, "ICMP echo reply passes");
});

test("WireGuard rate-limits per-sender handshake initiation floods before processing", () => {
	let aNow = 1000;
	let bNow = 1000;
	const aPriv = randomBytes(32), bPriv = randomBytes(32);
	const aPub = x25519Public(aPriv), bPub = x25519Public(bPriv);
	const bSent: Uint8Array[] = [];
	const aSent: Uint8Array[] = [];
	const aClock = { now: () => aNow, setTimeout: () => 0, clearTimeout: () => {} };
	const bClock = { now: () => bNow, setTimeout: () => 0, clearTimeout: () => {} };
	const a = new WgDevice({ privateKey: aPriv, clock: aClock, send: (_p, dg) => aSent.push(dg), onPacket: () => {} });
	const b = new WgDevice({ privateKey: bPriv, clock: bClock, send: (_p, dg) => bSent.push(dg), onPacket: () => {} });
	a.setPeer(bPub, { allowedIPs: ["10.0.0.2/32"] });
	b.setPeer(aPub, { allowedIPs: ["10.0.0.1/32"] });

	// Exhaust the sender's 8-packet burst with bogus initiation packets (bad MACs, so
	// WireGuard's post-crypto lastInitiationConsumption check is never reached).
	const bogus = new Uint8Array(148);
	bogus[0] = 1; // MSG_INITIATION
	for (let i = 0; i < 8; i++) b.receive(aPub, bogus);

	// The 9th initiation at t=1000 — even though cryptographically valid — must be dropped
	// by the pre-crypto per-sender rate limiter before #checkMacs / X25519.
	aNow += 6000;
	a.initiateHandshake(bPub);
	const init1 = aSent.pop();
	assert.ok(init1);
	b.receive(aPub, init1);
	assert.equal(bSent.length, 0, "valid initiation dropped once per-sender burst is exhausted");

	// After one refill interval (500 ms), one token is available and the handshake succeeds.
	bNow += 500;
	aNow += 6000;
	a.initiateHandshake(bPub);
	const init2 = aSent.pop();
	assert.ok(init2);
	b.receive(aPub, init2);
	assert.equal(bSent.length, 1, "initiation accepted after token bucket refills");
	a.close();
	b.close();
});
