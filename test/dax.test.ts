// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// End-to-end tests for XFS on kwblk (Step 1a) and XFS -o dax=always on kwdax
// inside memory64 linear memory (Step 1b + online resize, snapshot/live-restore,
// crash journal replay, large xattrs, punch-hole, and FITRIM).
//
//   node --test test/dax.test.ts
//   UNKERNEL_TEST_DAX_KERNEL=path   memory64 kernel with XFS + FS_DAX + kwdax
//                                   (default: vendor/build/kernel-dax/vmlinux)

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, truncateSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import test, { after, before } from "node:test";
import { fileURLToPath } from "node:url";
import { FileDaxDisk, FileDisk, createKernel, decodeSnapshot, encodeSnapshot, loadKernelModule, nodeFs, type KernelInstance, type KernelSnapshot, type SnapshotOptions } from "../js/node.ts";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const kernelPath = path.resolve(process.env.UNKERNEL_TEST_DAX_KERNEL ?? path.join(root, "vendor/build/kernel-dax/vmlinux"));
const initrdPath = path.resolve(process.env.UNKERNEL_TEST_INITRD ?? path.join(root, "vendor/build/initramfs/base.cpio"));
const KERNEL_TROUBLE = /WARNING|BUG|Oops|Call trace|INFO: rcu| stall|blocked for more/;
const MIB = 1024 * 1024;

function findTool(name: string): string | undefined {
	for (const dir of [...(process.env.PATH ?? "").split(":"), "/usr/sbin", "/sbin"]) {
		if (!dir) continue;
		const p = path.join(dir, name);
		if (existsSync(p)) return p;
	}
	return undefined;
}

const mkfsXfs = findTool("mkfs.xfs");
const xfsRepair = findTool("xfs_repair");
const hasKernel = existsSync(kernelPath) && existsSync(initrdPath);
const skipReason = !hasKernel
	? `missing ${kernelPath} or ${initrdPath} (run kernel/build.sh dax && kernel/build.sh base)`
	: !mkfsXfs || !xfsRepair
		? "mkfs.xfs / xfs_repair not found (install xfsprogs)"
		: false;

const workDir = mkdtempSync(path.join(tmpdir(), "kw-dax-e2e-"));
const binDir = path.join(workDir, "bin");
let cachedModule: WebAssembly.Module | undefined;
let cachedInitrd: Uint8Array | undefined;

function getKernelAssets(): { mod: WebAssembly.Module; initrd: Uint8Array } {
	assert.ok(cachedModule && cachedInitrd, "kernel assets not loaded");
	return { mod: cachedModule, initrd: cachedInitrd };
}

function makeXfsImage(filePath: string, sizeMiB: number): void {
	writeFileSync(filePath, "");
	truncateSync(filePath, sizeMiB * MIB);
	const r = spawnSync(mkfsXfs!, ["-f", "-b", "size=4096", "-m", "reflink=0", filePath], { encoding: "utf8" });
	assert.equal(r.status, 0, `mkfs.xfs failed: ${r.stderr}\n${r.stdout}`);
}

function checkXfsRepair(filePath: string): void {
	const r = spawnSync(xfsRepair!, ["-n", filePath], { encoding: "utf8" });
	assert.equal(r.status, 0, `xfs_repair -n failed:\nstdout: ${r.stdout}\nstderr: ${r.stderr}`);
}

function findPageAlignedBytes(haystack: Uint8Array, needle: Uint8Array): number {
	outer: for (let i = 0; i <= haystack.length - needle.length; i += 4096) {
		if (haystack[i] !== needle[0]) continue;
		for (let j = 1; j < needle.length; j++) {
			if (haystack[i + j] !== needle[j]) continue outer;
		}
		return i;
	}
	return -1;
}

async function snapshotQuiet(vm: KernelInstance, opts: SnapshotOptions = {}): Promise<KernelSnapshot> {
	for (let i = 0; i < 20; i++) {
		try {
			return await vm.snapshot(opts);
		} catch (e) {
			if (!/in flight/.test((e as Error).message) || i === 19) throw e;
			await new Promise((r) => setTimeout(r, 50));
		}
	}
	throw new Error("unreachable");
}

function waitForSectorsCmd(expectedSectors: number): string {
	return [
		"for i in $(seq 1 100); do",
		"  sz=$(cat /sys/block/kwdax0/size)",
		`  if [ "$sz" = "${expectedSectors}" ]; then break; fi`,
		"  sleep 0.05",
		"done",
		"echo size_after=$(cat /sys/block/kwdax0/size)",
	].join("\n");
}

before(async () => {
	if (skipReason) return;
	mkdirSync(binDir, { recursive: true });
	const r = spawnSync(process.env.ZIG ?? "zig", [
		"cc", "-target", "aarch64-linux-musl", "-mcpu=generic", "-static", "-O2", "-s",
		"-o", path.join(binDir, "daxtest"), path.join(root, "test/dax/daxtest.c"),
	], { encoding: "utf8" });
	assert.equal(r.status, 0, `building daxtest: ${r.stderr}`);
	cachedModule = await loadKernelModule(readFileSync(kernelPath));
	cachedInitrd = readFileSync(initrdPath);
});

after(() => {
	rmSync(workDir, { recursive: true, force: true });
});

test("Step 1a: XFS mount, r/w, /proc/kwpark, and xfs_repair over kwblk", { skip: skipReason, timeout: 120_000 }, async () => {
	const img = path.join(workDir, "kwblk.xfs");
	makeXfsImage(img, 320);
	const disk = new FileDisk(img);
	const { mod, initrd } = getKernelAssets();

	const vm = await createKernel({
		kernel: mod,
		initrd,
		cmdline: "console=hvc0 rdinit=/init",
		memoryMiB: 512,
		disks: [disk],
		vsock: true,
	});
	try {
		const res = await vm.exec("sh", ["-c", [
			"set -e",
			"mkdir -p /mnt/xfs",
			"mount -t xfs /dev/wda /mnt/xfs",
			"echo 'hello-xfs-kwblk' > /mnt/xfs/hello.txt",
			"dd if=/dev/urandom of=/mnt/xfs/rand.bin bs=4096 count=32 2>/dev/null",
			"sync",
			"cat /mnt/xfs/hello.txt",
			"echo 1 > /proc/kwpark",
			"sleep 0.2",
			"cat /proc/kwpark",
			"dmesg | grep -i xfs || true",
			"umount /mnt/xfs",
		].join("\n")]);
		assert.equal(res.exitCode, 0, `guest script failed:\nstdout: ${res.stdout}\nstderr: ${res.stderr}`);
		assert.match(res.stdout, /hello-xfs-kwblk/);
		assert.match(res.stdout, /result 0 .*blocker -/);

		const dmesg = await vm.exec("dmesg");
		assert.doesNotMatch(dmesg.stdout, KERNEL_TROUBLE, `kernel warnings:\n${dmesg.stdout}`);

		await vm.exec("poweroff", ["-f"]).catch(() => {});
		await vm.stop();
	} finally {
		await vm.stop().catch(() => {});
		disk.close();
	}
	checkXfsRepair(img);
});

test("Step 1b: XFS -o dax=always on kwdax (mmap+JIT, host direct DAX, growfs, park/snapshot, xfs_repair)", { skip: skipReason, timeout: 180_000 }, async () => {
	const img = path.join(workDir, "kwdax.xfs");
	makeXfsImage(img, 384);
	const daxDisk = new FileDaxDisk(img, { windowLen: 512 * MIB });
	const { mod, initrd } = getKernelAssets();

	const vm = await createKernel({
		kernel: mod,
		initrd,
		cmdline: "console=hvc0 rdinit=/init",
		memoryMiB: 512,
		dax: [daxDisk],
		mounts: { "/mnt/test": { fs: nodeFs(binDir), readOnly: true } },
		vsock: true,
	});
	try {
		assert.equal(vm.memory64, true);
		assert.equal(vm.memoryMiB, 512);
		assert.ok(vm.dax, "vm.dax should be attached");

		// Verify /dev/kwdax0 and mount with -o dax=always.
		const mountRes = await vm.exec("sh", ["-c", [
			"set -e",
			"test -b /dev/kwdax0",
			"echo dax_flag=$(cat /sys/block/kwdax0/queue/dax)",
			"echo size_before=$(cat /sys/block/kwdax0/size)",
			"mkdir -p /mnt/xfs",
			"mount -t xfs -o dax=always /dev/kwdax0 /mnt/xfs",
			"grep /mnt/xfs /proc/mounts",
			"dmesg | grep -iE 'kwdax|xfs.*dax|dax.*enabled' || true",
		].join("\n")]);
		assert.equal(mountRes.exitCode, 0, `mount failed:\nstdout: ${mountRes.stdout}\nstderr: ${mountRes.stderr}`);
		assert.match(mountRes.stdout, /dax_flag=1/);
		assert.match(mountRes.stdout, /size_before=786432/);
		assert.match(mountRes.stdout, /dax=always/);
		assert.match(mountRes.stdout, /kwdax: kwdax0:/);
		assert.doesNotMatch(mountRes.stdout, /Turning off DAX/i);

		// Run rw + mmap(MAP_SHARED) + JIT + direct host DAX window verification.
		const proc = await vm.spawn("/mnt/test/daxtest", ["rw-mmap", "/mnt/xfs/dax.bin", "host"], { pty: false });
		const reader = proc.stdout.getReader();
		const writer = proc.stdin.getWriter();
		const dec = new TextDecoder();
		let stdoutBuf = "";
		let stderrBuf = "";
		void (async () => {
			const er = proc.stderr.getReader();
			for (;;) {
				const { done, value } = await er.read();
				if (done) break;
				stderrBuf += dec.decode(value, { stream: true });
			}
		})();

		let hostChecked = false;
		for (;;) {
			const { done, value } = await reader.read();
			if (done) break;
			stdoutBuf += dec.decode(value, { stream: true });
			if (!hostChecked && stdoutBuf.includes("MMAP_READY ")) {
				hostChecked = true;
				const m = /MMAP_READY (\S+)/.exec(stdoutBuf);
				assert.ok(m, `missing marker in: ${stdoutBuf}`);
				const markerBytes = new TextEncoder().encode(m[1]!);
				const win = vm.dax!.window(0).subarray(0, 384 * MIB);
				const off = findPageAlignedBytes(win, markerBytes);
				assert.ok(off >= 0, "mmap write was not immediately visible in host DAX window (page cache fallback?)");
				// Write a direct reply into the DAX window from the host; guest must see it via mmap without page cache!
				const reply = new TextEncoder().encode("KWDAX_HOST_DIRECT_REPLY_FEDCBA9876543210\0");
				win.set(reply, off + 64);
				await writer.write(new TextEncoder().encode("ok\n"));
			}
		}
		await proc.ended;
		assert.equal(proc.exitCode, 0, `daxtest failed:\nstdout: ${stdoutBuf}\nstderr: ${stderrBuf}`);
		assert.match(stdoutBuf, /dax=1/);
		assert.match(stdoutBuf, /mmap-jit: ok/);
		assert.match(stdoutBuf, /mmap-host-direct: ok/);
		assert.match(stdoutBuf, /ALL_OK/);
		assert.ok(vm.stats().jit.compiled > 0, "expected kwemu JIT to compile guest code");

		// Online resize: grow 384 MiB -> 512 MiB via host IRQ and grow XFS online!
		vm.dax!.resize(0, 512 * MIB);
		const growRes = await vm.exec("sh", ["-c", [
			"set -e",
			waitForSectorsCmd(1048576),
			"/mnt/test/daxtest growfs /mnt/xfs 131072",
			"echo 'grown-ok' > /mnt/xfs/after-grow.txt",
			"sync",
		].join("\n")]);
		assert.equal(growRes.exitCode, 0, `growfs failed:\nstdout: ${growRes.stdout}\nstderr: ${growRes.stderr}`);
		assert.match(growRes.stdout, /size_after=1048576/);
		assert.match(growRes.stdout, /growfs: blocks \d+ -> \d+/);

		// /proc/kwpark check while XFS is mounted on DAX.
		const parkRes = await vm.exec("sh", ["-c", "echo 1 > /proc/kwpark && sleep 0.2 && cat /proc/kwpark"]);
		assert.equal(parkRes.exitCode, 0);
		assert.match(parkRes.stdout, /result 0 .*blocker -/);

		// Kernel.snapshot() check: must copy ONLY 512 MiB RAM and never touch ZONE_DEVICE PFNs!
		const snap = await snapshotQuiet(vm);
		assert.equal(snap.memory.byteLength, 512 * MIB);
		assert.ok((snap.freeBytes ?? 0) > 0, "expected free pages bitmap to exclude free RAM pages");

		// vm.sync() check on a DAX-only VM: dirty an MAP_SHARED mmap without fsync/msync and
		// verify vm.sync() drives WASM_IRQ_SYNC -> kwdax_sync_all() -> FileDaxDisk.commit().
		const dirtyRes = await vm.exec("sh", ["-c", "/mnt/test/daxtest write-pattern /mnt/xfs/vm-sync-mmap 1 0x88 mmap-nosync"]);
		assert.equal(dirtyRes.exitCode, 0, `mmap-nosync failed: ${dirtyRes.stderr}`);
		const commitsBeforeSync = daxDisk.stats.commits;
		assert.equal(await vm.sync(), true, "vm.sync() must wait for DAX commit completion");
		assert.ok(daxDisk.stats.commits > commitsBeforeSync, "expected vm.sync() to trigger wasm_driver_dax_commit");

		// Unmount cleanly and check dmesg.
		const umountRes = await vm.exec("sh", ["-c", "umount /mnt/xfs && dmesg"]);
		assert.equal(umountRes.exitCode, 0, `umount failed: ${umountRes.stderr}`);
		assert.doesNotMatch(umountRes.stdout, KERNEL_TROUBLE, `kernel warnings:\n${umountRes.stdout}`);

		await vm.stop();
	} finally {
		await vm.stop().catch(() => {});
		daxDisk.close();
	}
	checkXfsRepair(img);
});

test("DAX resize: online grow 320 -> 768 MiB across SPARSEMEM sections + reboot persistence", { skip: skipReason, timeout: 300_000 }, async () => {
	const WINDOW = 1024 * MIB;
	const INITIAL = 320 * MIB;
	const GROWN = 768 * MIB;
	const INITIAL_SECTORS = INITIAL / 512; // 655360
	const GROWN_SECTORS = GROWN / 512; // 1572864
	const GROWN_BLOCKS = GROWN / 4096; // 196608

	const img = path.join(workDir, "resize.xfs");
	makeXfsImage(img, 320);
	const { mod, initrd } = getKernelAssets();

	// VM 1: mount 320 MiB XFS in 1 GiB DAX window, reject invalid resizes, grow online to 768 MiB,
	// write 352 MiB (> initial 320 MiB, crossing multiple 128 MiB SPARSEMEM sections), unmount, repair -n.
	const disk1 = new FileDaxDisk(img, { windowLen: WINDOW });
	const vm1 = await createKernel({
		kernel: mod,
		initrd,
		cmdline: "console=hvc0 rdinit=/init",
		memoryMiB: 512,
		dax: [disk1],
		mounts: { "/mnt/test": { fs: nodeFs(binDir), readOnly: true } },
		vsock: true,
	});
	try {
		const prep = await vm1.exec("sh", ["-c", [
			"set -e",
			"echo size_init=$(cat /sys/block/kwdax0/size)",
			"mkdir -p /mnt/xfs",
			"mount -t xfs -o dax=always /dev/kwdax0 /mnt/xfs",
			"/mnt/test/daxtest write-pattern /mnt/xfs/first 8 0x33 sync",
		].join("\n")]);
		assert.equal(prep.exitCode, 0, `vm1 prep failed:\nstdout: ${prep.stdout}\nstderr: ${prep.stderr}`);
		assert.match(prep.stdout, new RegExp(`size_init=${INITIAL_SECTORS}`));
		assert.match(prep.stdout, /dax=1/);
		assert.match(prep.stdout, /write-pattern: ok \/mnt\/xfs\/first 8 MiB/);

		// Invalid resizes (shrink and past-window) must throw on host and leave guest size unchanged.
		assert.throws(() => vm1.dax!.resize(0, 256 * MIB), /invalid resize/);
		assert.throws(() => vm1.dax!.resize(0, 2 * WINDOW), /invalid resize/);
		const checkUnchanged = await vm1.exec("cat", ["/sys/block/kwdax0/size"]);
		assert.equal(checkUnchanged.exitCode, 0);
		assert.equal(checkUnchanged.stdout.trim(), String(INITIAL_SECTORS));

		// Grow online to 768 MiB, grow XFS online, and write 352 MiB (> initial 320 MiB!).
		vm1.dax!.resize(0, GROWN);
		const grown = await vm1.exec("sh", ["-c", [
			"set -e",
			waitForSectorsCmd(GROWN_SECTORS),
			`/mnt/test/daxtest growfs /mnt/xfs ${GROWN_BLOCKS}`,
			"/mnt/test/daxtest write-pattern /mnt/xfs/second 352 0x77 sync",
			"umount /mnt/xfs",
			"dmesg",
		].join("\n")]);
		assert.equal(grown.exitCode, 0, `vm1 grow/write failed:\nstdout: ${grown.stdout}\nstderr: ${grown.stderr}`);
		assert.match(grown.stdout, new RegExp(`size_after=${GROWN_SECTORS}`));
		const bytesMatch = /growfs: blocks \d+ -> \d+ \(bsize=\d+\) bytes=(\d+)/.exec(grown.stdout);
		assert.ok(bytesMatch, `missing growfs bytes output:\n${grown.stdout}`);
		assert.ok(Number(bytesMatch[1]) > INITIAL * 2, `grown fs ${bytesMatch[1]} should exceed 2x initial (${INITIAL * 2})`);
		assert.match(grown.stdout, /write-pattern: ok \/mnt\/xfs\/second 352 MiB/);
		assert.doesNotMatch(grown.stdout, KERNEL_TROUBLE, `kernel warnings:\n${grown.stdout}`);

		await vm1.stop();
	} finally {
		await vm1.stop().catch(() => {});
		disk1.close();
	}
	checkXfsRepair(img);

	// VM 2: fresh boot on the grown image (1 GiB window), verify 768 MiB capacity and both files byte-for-byte!
	const disk2 = new FileDaxDisk(img, { windowLen: WINDOW });
	assert.equal(disk2.diskSize, GROWN);
	const vm2 = await createKernel({
		kernel: mod,
		initrd,
		cmdline: "console=hvc0 rdinit=/init",
		memoryMiB: 512,
		dax: [disk2],
		mounts: { "/mnt/test": { fs: nodeFs(binDir), readOnly: true } },
		vsock: true,
	});
	try {
		const verify = await vm2.exec("sh", ["-c", [
			"set -e",
			"echo size_reopen=$(cat /sys/block/kwdax0/size)",
			"mkdir -p /mnt/xfs",
			"mount -t xfs -o dax=always /dev/kwdax0 /mnt/xfs",
			"/mnt/test/daxtest verify-pattern /mnt/xfs/first 8 0x33",
			"/mnt/test/daxtest verify-pattern /mnt/xfs/second 352 0x77",
			"umount /mnt/xfs",
			"dmesg",
		].join("\n")]);
		assert.equal(verify.exitCode, 0, `vm2 verify failed:\nstdout: ${verify.stdout}\nstderr: ${verify.stderr}`);
		assert.match(verify.stdout, new RegExp(`size_reopen=${GROWN_SECTORS}`));
		assert.match(verify.stdout, /verify-pattern: ok \/mnt\/xfs\/first 8 MiB/);
		assert.match(verify.stdout, /verify-pattern: ok \/mnt\/xfs\/second 352 MiB/);
		assert.doesNotMatch(verify.stdout, KERNEL_TROUBLE, `kernel warnings:\n${verify.stdout}`);

		await vm2.stop();
	} finally {
		await vm2.stop().catch(() => {});
		disk2.close();
	}
	checkXfsRepair(img);
});

test("DAX snapshot + live restore: online grow 320 -> 640 MiB, unsynced dirty mmap, and 2 isolated forks", { skip: skipReason, timeout: 300_000 }, async () => {
	const WINDOW = 768 * MIB;
	const INITIAL = 320 * MIB;
	const GROWN = 640 * MIB;
	const GROWN_SECTORS = GROWN / 512; // 1310720
	const GROWN_BLOCKS = GROWN / 4096; // 163840

	const origImg = path.join(workDir, "snap-orig.xfs");
	const fork1Img = path.join(workDir, "snap-fork1.xfs");
	const fork2Img = path.join(workDir, "snap-fork2.xfs");
	const wrongSizeImg = path.join(workDir, "snap-wrong-size.xfs");
	makeXfsImage(origImg, 320);
	makeXfsImage(wrongSizeImg, 320);
	const { mod, initrd } = getKernelAssets();
	const mounts = () => ({ "/mnt/test": { fs: nodeFs(binDir), readOnly: true } });

	let snap!: KernelSnapshot;
	const origDisk = new FileDaxDisk(origImg, { windowLen: WINDOW });
	assert.equal(origDisk.diskSize, INITIAL);
	const vm = await createKernel({
		kernel: mod,
		initrd,
		cmdline: "console=hvc0 rdinit=/init",
		memoryMiB: 512,
		dax: [origDisk],
		mounts: mounts(),
		vsock: true,
	});
	try {
		const prep = await vm.exec("sh", ["-c", [
			"set -e",
			"mkdir -p /mnt/xfs",
			"mount -t xfs -o dax=always /dev/kwdax0 /mnt/xfs",
			"/mnt/test/daxtest write-pattern /mnt/xfs/before-grow 4 0x11 sync",
		].join("\n")]);
		assert.equal(prep.exitCode, 0, `prep failed:\nstdout: ${prep.stdout}\nstderr: ${prep.stderr}`);

		// Grow online 320 -> 640 MiB and run xfs_growfs.
		vm.dax!.resize(0, GROWN);
		const afterGrow = await vm.exec("sh", ["-c", [
			"set -e",
			waitForSectorsCmd(GROWN_SECTORS),
			`/mnt/test/daxtest growfs /mnt/xfs ${GROWN_BLOCKS}`,
			"/mnt/test/daxtest write-pattern /mnt/xfs/after-grow 4 0x22 sync",
			// Write & mmap dirty-at-snap WITHOUT fsync or msync so DaxHost.commitAll() must flush it!
			"/mnt/test/daxtest write-pattern /mnt/xfs/dirty-at-snap 1 0x33 mmap-nosync",
		].join("\n")]);
		assert.equal(afterGrow.exitCode, 0, `afterGrow failed:\nstdout: ${afterGrow.stdout}\nstderr: ${afterGrow.stderr}`);
		assert.match(afterGrow.stdout, new RegExp(`size_after=${GROWN_SECTORS}`));
		assert.match(afterGrow.stdout, /write-pattern: ok \/mnt\/xfs\/dirty-at-snap 1 MiB seed=0x33 mode=mmap-nosync/);

		// Snapshot WITHOUT fsfreeze and WITHOUT dropCaches (so dirty-at-snap stays genuinely unsynced in XFS/DAX!).
		// Copy the committed disk image inside commit() while the guest is held at the exact consistent point,
		// then hold -> "continue" so the original VM resumes seamlessly.
		const rawSnap = await snapshotQuiet(vm, {
			dropCaches: false,
			commit: () => {
				copyFileSync(origImg, fork1Img);
				copyFileSync(origImg, fork2Img);
			},
			hold: () => "continue",
		});
		snap = decodeSnapshot(encodeSnapshot(rawSnap));
		assert.equal(snap.memory.byteLength, 512 * MIB);
		assert.equal(snap.devices.dax?.length, 1);
		assert.equal(snap.devices.dax![0]!.diskSize, GROWN);
		assert.equal(snap.devices.dax![0]!.windowLen, WINDOW);

		// Continue writing in the original VM after snapshot, unmount, and verify clean dmesg.
		const origCont = await vm.exec("sh", ["-c", [
			"set -e",
			"/mnt/test/daxtest verify-pattern /mnt/xfs/before-grow 4 0x11",
			"/mnt/test/daxtest verify-pattern /mnt/xfs/after-grow 4 0x22",
			"/mnt/test/daxtest verify-pattern /mnt/xfs/dirty-at-snap 1 0x33",
			"/mnt/test/daxtest write-pattern /mnt/xfs/orig-after-snap 2 0x44 sync",
			"umount /mnt/xfs",
			"dmesg",
		].join("\n")]);
		assert.equal(origCont.exitCode, 0, `origCont failed:\nstdout: ${origCont.stdout}\nstderr: ${origCont.stderr}`);
		assert.doesNotMatch(origCont.stdout, KERNEL_TROUBLE, `kernel warnings:\n${origCont.stdout}`);

		await vm.stop();
	} finally {
		await vm.stop().catch(() => {});
		origDisk.close();
	}
	checkXfsRepair(origImg);

	// Restoring a DAX snapshot without DAX, with a mismatched diskSize, or onto a same-sized
	// image whose backing contents changed (origImg was written after snapshot) must fail loudly.
	await assert.rejects(
		createKernel({ kernel: mod, restore: snap, mounts: mounts(), vsock: true, log: () => {} }),
		/1 DAX device\(s\), which this machine is not given/,
	);
	const wrongDisk = new FileDaxDisk(wrongSizeImg, { windowLen: WINDOW });
	try {
		await assert.rejects(
			createKernel({ kernel: mod, restore: snap, dax: [wrongDisk], mounts: mounts(), vsock: true, log: () => {} }),
			/kwdax0 diskSize/,
		);
	} finally {
		wrongDisk.close();
	}
	const mutatedDisk = new FileDaxDisk(origImg, { windowLen: WINDOW });
	try {
		await assert.rejects(
			createKernel({ kernel: mod, restore: snap, dax: [mutatedDisk], mounts: mounts(), vsock: true, log: () => {} }),
			/backing contents\/identity/,
		);
	} finally {
		mutatedDisk.close();
	}

	// Restore the same snapshot into two independent forked VMs on fork1.xfs and fork2.xfs!
	const forks = [
		{ name: "fork1", other: "fork2", img: fork1Img, seed: "0x51" },
		{ name: "fork2", other: "fork1", img: fork2Img, seed: "0x62" },
	];
	for (const f of forks) {
		const forkDisk = new FileDaxDisk(f.img, { windowLen: WINDOW });
		assert.equal(forkDisk.diskSize, GROWN);
		const vmFork = await createKernel({
			kernel: mod,
			restore: snap,
			dax: [forkDisk],
			mounts: mounts(),
			vsock: true,
		});
		try {
			const res = await vmFork.exec("sh", ["-c", [
				"set -e",
				"grep '/mnt/xfs' /proc/mounts",
				"echo fork_size=$(cat /sys/block/kwdax0/size)",
				"/mnt/test/daxtest verify-pattern /mnt/xfs/before-grow 4 0x11",
				"/mnt/test/daxtest verify-pattern /mnt/xfs/after-grow 4 0x22",
				"/mnt/test/daxtest verify-pattern /mnt/xfs/dirty-at-snap 1 0x33",
				"test ! -e /mnt/xfs/orig-after-snap",
				`test ! -e /mnt/xfs/${f.other}.txt`,
				`echo 'only-${f.name}' > /mnt/xfs/${f.name}.txt`,
				`/mnt/test/daxtest write-pattern /mnt/xfs/only-${f.name}.bin 2 ${f.seed} sync`,
				`/mnt/test/daxtest verify-pattern /mnt/xfs/only-${f.name}.bin 2 ${f.seed}`,
				"umount /mnt/xfs",
				"dmesg",
			].join("\n")]);
			assert.equal(res.exitCode, 0, `${f.name} failed:\nstdout: ${res.stdout}\nstderr: ${res.stderr}`);
			assert.match(res.stdout, /dax=always/);
			assert.match(res.stdout, new RegExp(`fork_size=${GROWN_SECTORS}`));
			assert.match(res.stdout, /verify-pattern: ok \/mnt\/xfs\/before-grow 4 MiB/);
			assert.match(res.stdout, /verify-pattern: ok \/mnt\/xfs\/after-grow 4 MiB/);
			assert.match(res.stdout, /verify-pattern: ok \/mnt\/xfs\/dirty-at-snap 1 MiB/);
			assert.doesNotMatch(res.stdout, KERNEL_TROUBLE, `${f.name} kernel warnings:\n${res.stdout}`);

			await vmFork.stop();
		} finally {
			await vmFork.stop().catch(() => {});
			forkDisk.close();
		}
		checkXfsRepair(f.img);
	}
});

test("DAX crash recovery: power-cut XFS log replay, large non-power-of-2 xattrs (VMALLOC_FLAT), PUNCH_HOLE, and FITRIM", { skip: skipReason, timeout: 240_000 }, async () => {
	const WINDOW = 512 * MIB;
	const img = path.join(workDir, "crash.xfs");
	makeXfsImage(img, 384);
	const { mod, initrd } = getKernelAssets();
	const mounts = () => ({ "/mnt/test": { fs: nodeFs(binDir), readOnly: true } });

	// VM 1: mount -o dax=always,discard, exercise large non-power-of-2 xattrs (12K/24K/48K/60K),
	// PUNCH_HOLE + FITRIM, write durable.bin (fsync) + unsynced.bin (no fsync, no umount), then hard stop!
	const disk1 = new FileDaxDisk(img, { windowLen: WINDOW });
	const vm1 = await createKernel({
		kernel: mod,
		initrd,
		cmdline: "console=hvc0 rdinit=/init",
		memoryMiB: 512,
		dax: [disk1],
		mounts: mounts(),
		vsock: true,
	});
	try {
		const res = await vm1.exec("sh", ["-c", [
			"set -e",
			"mkdir -p /mnt/xfs",
			"mount -t xfs -o dax=always,discard /dev/kwdax0 /mnt/xfs",
			"/mnt/test/daxtest write-pattern /mnt/xfs/synced.bin 4 0x55 sync",
			"/mnt/test/daxtest xattr-set /mnt/xfs/xattr.bin",
			"/mnt/test/daxtest punch-trim /mnt/xfs /mnt/xfs/punch.bin",
			"/mnt/test/daxtest write-pattern /mnt/xfs/durable.bin 4 0x66 sync",
			"/mnt/test/daxtest write-pattern /mnt/xfs/unsynced.bin 2 0x77 nosync",
			"dmesg",
		].join("\n")]);
		assert.equal(res.exitCode, 0, `vm1 workload failed:\nstdout: ${res.stdout}\nstderr: ${res.stderr}`);
		assert.match(res.stdout, /xattr-set: ok \(12K, 24K, 48K, 60K\)/);
		assert.match(res.stdout, /punch-verify: ok/);
		assert.match(res.stdout, /punch-trim: ok \(punched=1536K, fitrim=\d+ bytes\)/);
		assert.doesNotMatch(res.stdout, KERNEL_TROUBLE, `vm1 kernel warnings:\n${res.stdout}`);
		assert.ok((vm1.stats().dax?.unmaps ?? 0) > 0, "expected PUNCH_HOLE/discard/FITRIM to invoke wasm_driver_dax_unmap");

		// Simulate hard power cut: stop VM abruptly with XFS still mounted and dirty!
		// FileDaxDisk.close() must NOT flush uncommitted pages on shutdown.
		const commitsBeforeStop = disk1.stats.commits;
		await vm1.stop({ reason: "simulated power cut" });
		disk1.close();
		assert.equal(disk1.stats.commits, commitsBeforeStop, "power-cut stop/close must not implicitly commit dirty DAX pages");
	} finally {
		await vm1.stop().catch(() => {});
		disk1.close();
	}

	// VM 2: fresh boot on the unmounted/dirty image, force XFS log recovery, verify all durable data + large xattrs!
	const disk2 = new FileDaxDisk(img, { windowLen: WINDOW });
	const vm2 = await createKernel({
		kernel: mod,
		initrd,
		cmdline: "console=hvc0 rdinit=/init",
		memoryMiB: 512,
		dax: [disk2],
		mounts: mounts(),
		vsock: true,
	});
	try {
		const res = await vm2.exec("sh", ["-c", [
			"set -e",
			"mkdir -p /mnt/xfs",
			"mount -t xfs -o dax=always /dev/kwdax0 /mnt/xfs",
			"/mnt/test/daxtest verify-pattern /mnt/xfs/synced.bin 4 0x55",
			"/mnt/test/daxtest verify-pattern /mnt/xfs/durable.bin 4 0x66",
			"/mnt/test/daxtest xattr-verify /mnt/xfs/xattr.bin",
			"/mnt/test/daxtest punch-verify /mnt/xfs/punch.bin",
			"umount /mnt/xfs",
			"dmesg",
		].join("\n")]);
		assert.equal(res.exitCode, 0, `vm2 recovery failed:\nstdout: ${res.stdout}\nstderr: ${res.stderr}`);
		assert.match(res.stdout, /Starting recovery/, "expected real XFS log recovery on mount after power cut");
		assert.match(res.stdout, /Ending recovery/, "expected XFS log recovery to complete cleanly");
		assert.match(res.stdout, /verify-pattern: ok \/mnt\/xfs\/synced\.bin 4 MiB/);
		assert.match(res.stdout, /verify-pattern: ok \/mnt\/xfs\/durable\.bin 4 MiB/);
		assert.match(res.stdout, /xattr-verify: ok \(12K, 24K, 48K, 60K\)/);
		assert.match(res.stdout, /punch-verify: ok/);
		assert.doesNotMatch(res.stdout, KERNEL_TROUBLE, `vm2 kernel warnings:\n${res.stdout}`);

		await vm2.stop();
	} finally {
		await vm2.stop().catch(() => {});
		disk2.close();
	}
	checkXfsRepair(img);
});
