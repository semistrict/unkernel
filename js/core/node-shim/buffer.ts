// SPDX-License-Identifier: MIT
// Copyright (C) 2026 rekernel contributors
// Universal Node.js Buffer implementation extending Uint8Array.

const utf8Enc = new TextEncoder();
const utf8Dec = new TextDecoder();

export type BufferEncoding = "utf8" | "utf-8" | "ascii" | "latin1" | "binary" | "hex" | "base64" | "base64url" | "ucs2" | "ucs-2" | "utf16le" | "utf-16le";

function normEnc(enc?: string): string {
	return (enc ?? "utf8").toLowerCase().replace("-", "");
}

function encodeString(str: string, encoding?: string): Uint8Array {
	const enc = normEnc(encoding);
	if (enc === "utf8" || enc === "") return utf8Enc.encode(str);
	if (enc === "latin1" || enc === "binary" || enc === "ascii") {
		const out = new Uint8Array(str.length);
		const mask = enc === "ascii" ? 0x7f : 0xff;
		for (let i = 0; i < str.length; i++) out[i] = str.charCodeAt(i) & mask;
		return out;
	}
	if (enc === "hex") {
		const len = Math.floor(str.length / 2);
		const out = new Uint8Array(len);
		for (let i = 0; i < len; i++) {
			const v = parseInt(str.slice(i * 2, i * 2 + 2), 16);
			if (Number.isNaN(v)) return out.subarray(0, i);
			out[i] = v;
		}
		return out;
	}
	if (enc === "base64" || enc === "base64url") {
		let b64 = str.replace(/\s+/g, "");
		if (enc === "base64url") b64 = b64.replace(/-/g, "+").replace(/_/g, "/");
		while (b64.length % 4) b64 += "=";
		const bin = atob(b64);
		const out = new Uint8Array(bin.length);
		for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
		return out;
	}
	if (enc === "utf16le" || enc === "ucs2") {
		const out = new Uint8Array(str.length * 2);
		for (let i = 0; i < str.length; i++) {
			const c = str.charCodeAt(i);
			out[i * 2] = c & 0xff;
			out[i * 2 + 1] = c >> 8;
		}
		return out;
	}
	throw new TypeError(`Unknown encoding: ${encoding}`);
}

function decodeBytes(bytes: Uint8Array, encoding?: string): string {
	const enc = normEnc(encoding);
	if (enc === "utf8" || enc === "") return utf8Dec.decode(bytes);
	if (enc === "latin1" || enc === "binary") {
		let s = "";
		for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]!);
		return s;
	}
	if (enc === "ascii") {
		let s = "";
		for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]! & 0x7f);
		return s;
	}
	if (enc === "hex") {
		let s = "";
		for (let i = 0; i < bytes.length; i++) s += bytes[i]!.toString(16).padStart(2, "0");
		return s;
	}
	if (enc === "base64" || enc === "base64url") {
		let bin = "";
		for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]!);
		const b64 = btoa(bin);
		return enc === "base64url" ? b64.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "") : b64;
	}
	if (enc === "utf16le" || enc === "ucs2") {
		let s = "";
		for (let i = 0; i + 1 < bytes.length; i += 2) s += String.fromCharCode(bytes[i]! | (bytes[i + 1]! << 8));
		return s;
	}
	throw new TypeError(`Unknown encoding: ${encoding}`);
}

export class ShimBuffer extends Uint8Array {
	static isBuffer(obj: unknown): obj is ShimBuffer {
		return obj instanceof ShimBuffer;
	}

	static isEncoding(encoding: unknown): encoding is BufferEncoding {
		if (typeof encoding !== "string") return false;
		const e = normEnc(encoding);
		return ["utf8", "ascii", "latin1", "binary", "hex", "base64", "base64url", "ucs2", "utf16le"].includes(e);
	}

	static alloc(size: number, fill?: string | Uint8Array | number, encoding?: BufferEncoding): ShimBuffer {
		const buf = new ShimBuffer(size);
		if (fill !== undefined && size > 0) buf.fill(fill as never, 0, size, encoding);
		return buf;
	}

	static allocUnsafe(size: number): ShimBuffer {
		return new ShimBuffer(size);
	}

	static allocUnsafeSlow(size: number): ShimBuffer {
		return new ShimBuffer(size);
	}

	static byteLength(str: string | ArrayBufferView | ArrayBuffer, encoding?: BufferEncoding): number {
		if (typeof str === "string") return encodeString(str, encoding).length;
		if (ArrayBuffer.isView(str)) return str.byteLength;
		if (str instanceof ArrayBuffer) return str.byteLength;
		return 0;
	}

	static override from(value: any, encodingOrOffset?: any, length?: any): ShimBuffer {
		if (typeof value === "string") {
			const encoded = encodeString(value, typeof encodingOrOffset === "string" ? (encodingOrOffset as BufferEncoding) : "utf8");
			const b = new ShimBuffer(encoded.length);
			b.set(encoded);
			return b;
		}
		if (value instanceof ArrayBuffer || (typeof SharedArrayBuffer !== "undefined" && value instanceof SharedArrayBuffer)) {
			const off = typeof encodingOrOffset === "number" ? encodingOrOffset : 0;
			const len = typeof length === "number" ? length : value.byteLength - off;
			return new ShimBuffer(value as ArrayBuffer, off, len);
		}
		if (ArrayBuffer.isView(value)) {
			const bytes = new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
			const b = new ShimBuffer(bytes.length);
			b.set(bytes);
			return b;
		}
		if (Array.isArray(value)) {
			const b = new ShimBuffer(value.length);
			for (let i = 0; i < value.length; i++) b[i] = Number(value[i]) & 0xff;
			return b;
		}
		if (value && typeof value === "object" && "type" in value && (value as { type?: unknown }).type === "Buffer" && Array.isArray((value as { data?: unknown }).data)) {
			return ShimBuffer.from((value as unknown as { data: number[] }).data);
		}
		throw new TypeError("The first argument must be of type string or an instance of Buffer, ArrayBuffer, or Array");
	}

	static concat(list: readonly Uint8Array[], totalLength?: number): ShimBuffer {
		const total = totalLength ?? list.reduce((a, b) => a + b.length, 0);
		const out = new ShimBuffer(total);
		let off = 0;
		for (const item of list) {
			if (off >= total) break;
			const take = Math.min(item.length, total - off);
			out.set(item.subarray(0, take), off);
			off += take;
		}
		return out;
	}

	static compare(a: Uint8Array, b: Uint8Array): number {
		const len = Math.min(a.length, b.length);
		for (let i = 0; i < len; i++) {
			if (a[i]! !== b[i]!) return a[i]! < b[i]! ? -1 : 1;
		}
		return a.length === b.length ? 0 : a.length < b.length ? -1 : 1;
	}

	override toString(encoding?: BufferEncoding, start = 0, end = this.length): string {
		const s = Math.max(0, start);
		const e = Math.min(this.length, end);
		return decodeBytes(this.subarray(s, e), encoding);
	}

	override subarray(begin?: number, end?: number): ShimBuffer {
		const sub = super.subarray(begin, end);
		Object.setPrototypeOf(sub, ShimBuffer.prototype);
		return sub as unknown as ShimBuffer;
	}

	override slice(start?: number, end?: number): ShimBuffer {
		return this.subarray(start, end);
	}

	write(str: string, offset = 0, length?: number, encoding?: BufferEncoding): number {
		if (typeof offset === "string") {
			encoding = offset as BufferEncoding;
			offset = 0;
			length = this.length;
		} else if (typeof length === "string") {
			encoding = length as BufferEncoding;
			length = this.length - offset;
		}
		const bytes = encodeString(str, encoding);
		const max = Math.min(bytes.length, length ?? this.length - offset, this.length - offset);
		if (max <= 0) return 0;
		this.set(bytes.subarray(0, max), offset);
		return max;
	}

	copy(target: Uint8Array, targetStart = 0, sourceStart = 0, sourceEnd = this.length): number {
		const s = Math.max(0, sourceStart);
		const e = Math.min(this.length, sourceEnd);
		const len = Math.max(0, Math.min(e - s, target.length - targetStart));
		target.set(this.subarray(s, s + len), targetStart);
		return len;
	}

	equals(other: Uint8Array): boolean {
		return ShimBuffer.compare(this, other) === 0;
	}

	compare(target: Uint8Array): number {
		return ShimBuffer.compare(this, target);
	}

	override indexOf(value: string | number | Uint8Array, byteOffset = 0, encoding?: BufferEncoding): number {
		const needle = typeof value === "number"
			? Uint8Array.of(value & 0xff)
			: typeof value === "string"
				? encodeString(value, encoding)
				: value;
		if (needle.length === 0) return Math.max(0, Math.min(byteOffset, this.length));
		let start = byteOffset < 0 ? Math.max(0, this.length + byteOffset) : byteOffset;
		outer: for (let i = start; i <= this.length - needle.length; i++) {
			for (let j = 0; j < needle.length; j++) {
				if (this[i + j] !== needle[j]) continue outer;
			}
			return i;
		}
		return -1;
	}

	override includes(value: string | number | Uint8Array, byteOffset = 0, encoding?: BufferEncoding): boolean {
		return this.indexOf(value as never, byteOffset, encoding) !== -1;
	}

	override fill(value: string | Uint8Array | number, offset = 0, end = this.length, encoding?: BufferEncoding): this {
		if (typeof value === "number") {
			super.fill(value & 0xff, offset, end);
			return this;
		}
		const bytes = typeof value === "string" ? encodeString(value, encoding) : value;
		if (!bytes.length) {
			super.fill(0, offset, end);
			return this;
		}
		for (let i = offset; i < end; i++) this[i] = bytes[(i - offset) % bytes.length]!;
		return this;
	}

	#dv(): DataView {
		return new DataView(this.buffer, this.byteOffset, this.byteLength);
	}

	readUInt8(offset = 0): number { return this[offset]!; }
	readInt8(offset = 0): number { return this.#dv().getInt8(offset); }
	readUInt16LE(offset = 0): number { return this.#dv().getUint16(offset, true); }
	readUInt16BE(offset = 0): number { return this.#dv().getUint16(offset, false); }
	readInt16LE(offset = 0): number { return this.#dv().getInt16(offset, true); }
	readInt16BE(offset = 0): number { return this.#dv().getInt16(offset, false); }
	readUInt32LE(offset = 0): number { return this.#dv().getUint32(offset, true); }
	readUInt32BE(offset = 0): number { return this.#dv().getUint32(offset, false); }
	readInt32LE(offset = 0): number { return this.#dv().getInt32(offset, true); }
	readInt32BE(offset = 0): number { return this.#dv().getInt32(offset, false); }
	readBigUInt64LE(offset = 0): bigint { return this.#dv().getBigUint64(offset, true); }
	readBigUInt64BE(offset = 0): bigint { return this.#dv().getBigUint64(offset, false); }
	readBigInt64LE(offset = 0): bigint { return this.#dv().getBigInt64(offset, true); }
	readBigInt64BE(offset = 0): bigint { return this.#dv().getBigInt64(offset, false); }
	readFloatLE(offset = 0): number { return this.#dv().getFloat32(offset, true); }
	readFloatBE(offset = 0): number { return this.#dv().getFloat32(offset, false); }
	readDoubleLE(offset = 0): number { return this.#dv().getFloat64(offset, true); }
	readDoubleBE(offset = 0): number { return this.#dv().getFloat64(offset, false); }

	writeUInt8(v: number, offset = 0): number { this[offset] = v & 0xff; return offset + 1; }
	writeInt8(v: number, offset = 0): number { this.#dv().setInt8(offset, v); return offset + 1; }
	writeUInt16LE(v: number, offset = 0): number { this.#dv().setUint16(offset, v, true); return offset + 2; }
	writeUInt16BE(v: number, offset = 0): number { this.#dv().setUint16(offset, v, false); return offset + 2; }
	writeInt16LE(v: number, offset = 0): number { this.#dv().setInt16(offset, v, true); return offset + 2; }
	writeInt16BE(v: number, offset = 0): number { this.#dv().setInt16(offset, v, false); return offset + 2; }
	writeUInt32LE(v: number, offset = 0): number { this.#dv().setUint32(offset, v, true); return offset + 4; }
	writeUInt32BE(v: number, offset = 0): number { this.#dv().setUint32(offset, v, false); return offset + 4; }
	writeInt32LE(v: number, offset = 0): number { this.#dv().setInt32(offset, v, true); return offset + 4; }
	writeInt32BE(v: number, offset = 0): number { this.#dv().setInt32(offset, v, false); return offset + 4; }
	writeBigUInt64LE(v: bigint, offset = 0): number { this.#dv().setBigUint64(offset, v, true); return offset + 8; }
	writeBigUInt64BE(v: bigint, offset = 0): number { this.#dv().setBigUint64(offset, v, false); return offset + 8; }
	writeBigInt64LE(v: bigint, offset = 0): number { this.#dv().setBigInt64(offset, v, true); return offset + 8; }
	writeBigInt64BE(v: bigint, offset = 0): number { this.#dv().setBigInt64(offset, v, false); return offset + 8; }
	writeFloatLE(v: number, offset = 0): number { this.#dv().setFloat32(offset, v, true); return offset + 4; }
	writeFloatBE(v: number, offset = 0): number { this.#dv().setFloat32(offset, v, false); return offset + 4; }
	writeDoubleLE(v: number, offset = 0): number { this.#dv().setFloat64(offset, v, true); return offset + 8; }
	writeDoubleBE(v: number, offset = 0): number { this.#dv().setFloat64(offset, v, false); return offset + 8; }

	toJSON(): { type: "Buffer"; data: number[] } {
		return { type: "Buffer", data: Array.from(this) };
	}
}

const fatalUtf8 = new TextDecoder("utf-8", { fatal: true });

export function createBufferModule() {
	function isUtf8(input: Uint8Array | ArrayBuffer): boolean {
		const view = input instanceof Uint8Array ? input : new Uint8Array(input);
		try { fatalUtf8.decode(view); return true; } catch { return false; }
	}
	function isAscii(input: Uint8Array | ArrayBuffer): boolean {
		const view = input instanceof Uint8Array ? input : new Uint8Array(input);
		for (let i = 0; i < view.length; i++) if (view[i]! > 0x7f) return false;
		return true;
	}
	const mod: Record<string, unknown> = {
		Buffer: ShimBuffer,
		SlowBuffer: ShimBuffer,
		Blob: globalThis.Blob,
		File: globalThis.File,
		atob: globalThis.atob,
		btoa: globalThis.btoa,
		isUtf8,
		isAscii,
		INSPECT_MAX_BYTES: 50,
		kMaxLength: 0x7fffffff,
		kStringMaxLength: 0x1fffffe8,
		constants: { MAX_LENGTH: 0x7fffffff, MAX_STRING_LENGTH: 0x1fffffe8 },
	};
	mod.default = mod;
	return mod;
}
