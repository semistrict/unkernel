// SPDX-License-Identifier: MIT
// Copyright (C) 2026 rekernel contributors
// Universal POSIX node:path implementation.

export interface ParsedPath {
	root: string;
	dir: string;
	base: string;
	ext: string;
	name: string;
}

function assertString(p: unknown): string {
	if (typeof p !== "string") throw new TypeError(`The "path" argument must be of type string. Received ${typeof p}`);
	return p;
}

export function isAbsolute(p: string): boolean {
	assertString(p);
	return p.length > 0 && p.charCodeAt(0) === 47;
}

export function normalize(p: string): string {
	assertString(p);
	if (p.length === 0) return ".";
	const abs = p.charCodeAt(0) === 47;
	const trailing = p.charCodeAt(p.length - 1) === 47;
	const parts = p.split("/");
	const out: string[] = [];
	for (const part of parts) {
		if (!part || part === ".") continue;
		if (part === "..") {
			if (out.length > 0 && out[out.length - 1] !== "..") out.pop();
			else if (!abs) out.push("..");
		} else {
			out.push(part);
		}
	}
	let res = out.join("/");
	if (!res && !abs) res = ".";
	if (res && trailing) res += "/";
	return abs ? "/" + res : res;
}

export function join(...paths: string[]): string {
	if (paths.length === 0) return ".";
	const joined = paths.filter((p) => {
		assertString(p);
		return p.length > 0;
	}).join("/");
	return joined.length === 0 ? "." : normalize(joined);
}

export function createPathModule(getCwd: () => string) {
	function resolve(...paths: string[]): string {
		let resolved = "";
		let abs = false;
		for (let i = paths.length - 1; i >= -1 && !abs; i--) {
			const p = i >= 0 ? assertString(paths[i]) : getCwd();
			if (!p) continue;
			resolved = resolved ? `${p}/${resolved}` : p;
			abs = p.charCodeAt(0) === 47;
		}
		const norm = normalize(resolved);
		if (norm.length > 1 && norm.endsWith("/")) return norm.slice(0, -1);
		return norm;
	}

	function relative(from: string, to: string): string {
		assertString(from);
		assertString(to);
		if (from === to) return "";
		const f = resolve(from);
		const t = resolve(to);
		if (f === t) return "";
		const fp = f === "/" ? [] : f.slice(1).split("/");
		const tp = t === "/" ? [] : t.slice(1).split("/");
		let common = 0;
		while (common < fp.length && common < tp.length && fp[common] === tp[common]) common++;
		const up = Array(fp.length - common).fill("..");
		return [...up, ...tp.slice(common)].join("/");
	}

	function dirname(p: string): string {
		assertString(p);
		if (!p) return ".";
		let end = p.length;
		while (end > 1 && p.charCodeAt(end - 1) === 47) end--;
		const slash = p.lastIndexOf("/", end - 1);
		if (slash === -1) return ".";
		if (slash === 0) return "/";
		let d = slash;
		while (d > 1 && p.charCodeAt(d - 1) === 47) d--;
		return p.slice(0, d);
	}

	function basename(p: string, suffix?: string): string {
		assertString(p);
		let end = p.length;
		while (end > 0 && p.charCodeAt(end - 1) === 47) end--;
		if (end === 0) return "";
		const slash = p.lastIndexOf("/", end - 1);
		let base = p.slice(slash + 1, end);
		if (suffix && base.endsWith(suffix)) base = base.slice(0, base.length - suffix.length);
		return base;
	}

	function extname(p: string): string {
		const b = basename(p);
		const dot = b.lastIndexOf(".");
		if (dot <= 0) return "";
		return b.slice(dot);
	}

	function parse(p: string): ParsedPath {
		assertString(p);
		const root = p.startsWith("/") ? "/" : "";
		const base = basename(p);
		const ext = extname(p);
		const name = ext ? base.slice(0, -ext.length) : base;
		const dir = p === "/" ? "/" : dirname(p);
		return { root, dir: !root && dir === "." && !p.includes("/") ? "" : dir, base, ext, name };
	}

	function format(obj: Partial<ParsedPath>): string {
		const dir = obj.dir || obj.root || "";
		const base = obj.base || `${obj.name || ""}${obj.ext || ""}`;
		if (!dir) return base;
		return dir === obj.root ? `${dir}${base}` : `${dir}/${base}`;
	}

	const posix = {
		sep: "/",
		delimiter: ":",
		normalize,
		join,
		resolve,
		isAbsolute,
		relative,
		dirname,
		basename,
		extname,
		parse,
		format,
		toNamespacedPath: (p: string) => p,
	};

	const mod = {
		...posix,
		posix,
		win32: posix,
		default: undefined as unknown,
	};
	mod.default = mod;
	return mod;
}
