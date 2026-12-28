#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 unkernel contributors
// Localize all defined symbols in a relocatable WebAssembly object file (.o)
// except an explicit keep list (by default: kw_unikernel_entry), report all
// strong/weak undefined symbols (resolved through the import section), and
// defer WASM_INIT_FUNCS (__attribute__((constructor))) so crt0 runs them after
// Linux boots rather than before _start finishes initializing the kernel.
//
// Usage:
//   node unikernel/tools/localize-wasm-obj.mjs <in.o> <out.o> [keep_sym...]

import { readFileSync, writeFileSync } from "node:fs";

const WASM_SYM_BINDING_WEAK = 0x01;
const WASM_SYM_BINDING_LOCAL = 0x02;
const WASM_SYM_VISIBILITY_HIDDEN = 0x04;
const WASM_SYM_UNDEFINED = 0x10;
const WASM_SYM_EXPLICIT_NAME = 0x40;

const SYMTAB_FUNCTION = 0;
const SYMTAB_DATA = 1;
const SYMTAB_GLOBAL = 2;
const SYMTAB_SECTION = 3;
const SYMTAB_EVENT = 4;
const SYMTAB_TABLE = 5;

const LINKING_SEGMENT_INFO = 5;
const LINKING_INIT_FUNCS = 6;
const LINKING_SYMBOL_TABLE = 8;

const WASM_SEG_FLAG_TLS = 0x02;

const SECTION_IMPORT = 2;

function readUleb(buf, pos) {
	let v = 0, shift = 0, byte;
	do {
		if (pos >= buf.length) throw new Error("truncated LEB128");
		byte = buf[pos++];
		v += (byte & 0x7f) * (2 ** shift);
		shift += 7;
	} while (byte & 0x80);
	return [v, pos];
}

function skipLeb(buf, pos) {
	let byte;
	do {
		if (pos >= buf.length) throw new Error("truncated LEB128");
		byte = buf[pos++];
	} while (byte & 0x80);
	return pos;
}

function writeUleb(n) {
	const out = [];
	do {
		let b = n & 0x7f;
		n = Math.floor(n / 128);
		if (n) b |= 0x80;
		out.push(b);
	} while (n);
	return Buffer.from(out);
}

function readStr(buf, pos) {
	const [len, start] = readUleb(buf, pos);
	const end = start + len;
	if (end > buf.length) throw new Error("truncated string");
	return [buf.subarray(start, end).toString("utf8"), end];
}

function writeStr(s) {
	const b = Buffer.from(s, "utf8");
	return Buffer.concat([writeUleb(b.length), b]);
}

function parseImportSection(buf, start, end) {
	const importedFuncs = [];
	const importedTables = [];
	const importedGlobals = [];
	const importedEvents = [];
	let p = start;
	let count;
	[count, p] = readUleb(buf, p);
	for (let i = 0; i < count && p < end; i++) {
		[, p] = readStr(buf, p); // module
		let field;
		[field, p] = readStr(buf, p); // name
		const kind = buf[p++];
		if (kind === 0x00) {
			p = skipLeb(buf, p);
			importedFuncs.push(field);
		} else if (kind === 0x01) {
			p++;
			const flags = buf[p++];
			p = skipLeb(buf, p);
			if (flags & 0x01) p = skipLeb(buf, p);
			importedTables.push(field);
		} else if (kind === 0x02) {
			const flags = buf[p++];
			p = skipLeb(buf, p);
			if (flags & 0x01) p = skipLeb(buf, p);
		} else if (kind === 0x03) {
			p += 2;
			importedGlobals.push(field);
		} else if (kind === 0x04) {
			p++;
			p = skipLeb(buf, p);
			importedEvents.push(field);
		} else {
			throw new Error(`unknown wasm import kind ${kind}`);
		}
	}
	return { importedFuncs, importedTables, importedGlobals, importedEvents };
}

/**
 * Rewrite the `linking` custom section of a relocatable wasm object so that:
 * 1. Every defined symbol not in `keep` (and not a deferred init func) becomes
 *    WASM_SYMBOL_BINDING_LOCAL | WASM_SYMBOL_VISIBILITY_HIDDEN.
 * 2. Every WASM_INIT_FUNCS entry (__attribute__((constructor))) is removed from
 *    LINKING_INIT_FUNCS and exported under a collision-free name `__uk_ctor_<k>`
 *    in priority order so crt0 can invoke them AFTER Linux boots.
 */
export function localizeWasmObject(input, keep = new Set(["kw_unikernel_entry"])) {
	const buf = Buffer.from(input.buffer, input.byteOffset, input.byteLength);
	if (buf.length < 8 || buf[0] !== 0 || buf[1] !== 0x61 || buf[2] !== 0x73 || buf[3] !== 0x6d)
		throw new Error("not a WebAssembly object file");

	const parts = [buf.subarray(0, 8)];
	let p = 8;
	let localizedCount = 0;
	let initFuncCount = 0;
	const kept = [];
	const undefinedSyms = [];
	const strongUndefinedSyms = [];
	const weakUndefinedSyms = [];
	const ctorNames = [];
	let imports = { importedFuncs: [], importedTables: [], importedGlobals: [], importedEvents: [] };
	let sawLinking = false;

	while (p < buf.length) {
		const secStart = p;
		const id = buf[p++];
		let size;
		[size, p] = readUleb(buf, p);
		const bodyStart = p;
		const bodyEnd = p + size;
		if (bodyEnd > buf.length) throw new Error("truncated wasm section");

		if (id === SECTION_IMPORT) {
			imports = parseImportSection(buf, bodyStart, bodyEnd);
		}

		if (id === 0) {
			const [secName, sp] = readStr(buf, bodyStart);
			if (secName === "linking") {
				sawLinking = true;
				const [ver, subStart0] = readUleb(buf, sp);
				if (ver !== 2) throw new Error(`unsupported wasm linking section version ${ver}`);

				// First pass: collect LINKING_INIT_FUNCS so we know which symtab
				// entries to expose as __uk_ctor_<k> before rewriting the symtab.
				const subsections = [];
				const initEntries = [];
				let q = subStart0;
				while (q < bodyEnd) {
					const subStart = q;
					const subId = buf[q++];
					let subSize;
					[subSize, q] = readUleb(buf, q);
					const subBody = q;
					const subEnd = q + subSize;
					if (subEnd > bodyEnd) throw new Error("truncated linking subsection");
					subsections.push({ subStart, subId, subBody, subEnd });
					if (subId === LINKING_INIT_FUNCS) {
						let r = subBody;
						let cnt;
						[cnt, r] = readUleb(buf, r);
						initFuncCount = cnt;
						for (let k = 0; k < cnt; k++) {
							let prio, symIdx;
							[prio, r] = readUleb(buf, r);
							[symIdx, r] = readUleb(buf, r);
							initEntries.push({ prio, symIdx, order: k });
						}
					}
					q = subEnd;
				}

				initEntries.sort((a, b) => (a.prio - b.prio) || (a.order - b.order));
				const symIdxToCtorName = new Map();
				for (const e of initEntries) {
					let cname = symIdxToCtorName.get(e.symIdx);
					if (!cname) {
						cname = `__uk_ctor_${symIdxToCtorName.size}`;
						symIdxToCtorName.set(e.symIdx, cname);
					}
					ctorNames.push(cname);
				}

				// Second pass: rewrite symbol table and strip LINKING_INIT_FUNCS.
				const subParts = [buf.subarray(bodyStart, subStart0)];
				for (const { subStart, subId, subBody, subEnd } of subsections) {
					if (subId === LINKING_INIT_FUNCS) {
						// Stripped: user ctors are called by __uk_run_user_ctors() in crt0 after boot.
						continue;
					}
					if (subId === LINKING_SEGMENT_INFO) {
						// Normalize custom user data section names (e.g. CPython's `.PyRuntime`)
						// into `.data.uk_*` so vmlinux.lds always places them before `_end`.
						let r = subBody;
						let segCount;
						[segCount, r] = readUleb(buf, r);
						const segParts = [writeUleb(segCount)];
						for (let s = 0; s < segCount; s++) {
							let segName, align, segFlags;
							[segName, r] = readStr(buf, r);
							[align, r] = readUleb(buf, r);
							[segFlags, r] = readUleb(buf, r);
							const isTls = (segFlags & WASM_SEG_FLAG_TLS) !== 0;
							const isStandard = segName === ".data" || segName.startsWith(".data.") ||
								segName === ".rodata" || segName.startsWith(".rodata.") ||
								segName === ".bss" || segName.startsWith(".bss.") ||
								segName === ".tdata" || segName.startsWith(".tdata.") ||
								segName === ".tbss" || segName.startsWith(".tbss.");
							const outName = (!isTls && !isStandard)
								? `.data.uk_${segName.replace(/[^a-zA-Z0-9_]/g, "_")}`
								: segName;
							segParts.push(writeStr(outName), writeUleb(align), writeUleb(segFlags));
						}
						const newSegBody = Buffer.concat(segParts);
						subParts.push(Buffer.from([subId]), writeUleb(newSegBody.length), newSegBody);
						continue;
					}
					if (subId === LINKING_SYMBOL_TABLE) {
						let r = subBody;
						let count;
						[count, r] = readUleb(buf, r);
						const symParts = [writeUleb(count)];
						for (let i = 0; i < count; i++) {
							const symStart = r;
							const kind = buf[r++];
							const flagsPos = r;
							let flags;
							[flags, r] = readUleb(buf, r);
							const flagsEnd = r;
							const isUndef = (flags & WASM_SYM_UNDEFINED) !== 0;
							const isWeak = (flags & WASM_SYM_BINDING_WEAK) !== 0;
							const isExplicitName = (flags & WASM_SYM_EXPLICIT_NAME) !== 0;
							let name = null;
							let idx = 0;

							if (kind === SYMTAB_FUNCTION || kind === SYMTAB_GLOBAL ||
							    kind === SYMTAB_EVENT || kind === SYMTAB_TABLE) {
								[idx, r] = readUleb(buf, r);
								if (!isUndef || isExplicitName) {
									[name, r] = readStr(buf, r);
								} else if (kind === SYMTAB_FUNCTION) {
									name = imports.importedFuncs[idx] ?? null;
								} else if (kind === SYMTAB_GLOBAL) {
									name = imports.importedGlobals[idx] ?? null;
								} else if (kind === SYMTAB_EVENT) {
									name = imports.importedEvents[idx] ?? null;
								} else if (kind === SYMTAB_TABLE) {
									name = imports.importedTables[idx] ?? null;
								}
							} else if (kind === SYMTAB_DATA) {
								[name, r] = readStr(buf, r);
								if (!isUndef) {
									[, r] = readUleb(buf, r); // segment index
									[, r] = readUleb(buf, r); // offset
									[, r] = readUleb(buf, r); // size
								}
							} else if (kind === SYMTAB_SECTION) {
								[, r] = readUleb(buf, r); // section index
							} else {
								throw new Error(`unknown wasm symbol kind ${kind}`);
							}

							const ctorRename = symIdxToCtorName.get(i);
							if (ctorRename && !isUndef && kind === SYMTAB_FUNCTION) {
								// Export deferred constructor under a unique global name for ctors.o
								symParts.push(
									Buffer.from([kind]),
									writeUleb(0),
									writeUleb(idx),
									writeStr(ctorRename),
								);
								kept.push(ctorRename);
								continue;
							}

							let newFlags = flags;
							if (isUndef) {
								if (name) {
									undefinedSyms.push(name);
									if (isWeak) weakUndefinedSyms.push(name);
									else strongUndefinedSyms.push(name);
								}
							} else if (kind !== SYMTAB_SECTION) {
								if (name && keep.has(name)) {
									kept.push(name);
								} else {
									newFlags = (flags & ~WASM_SYM_BINDING_WEAK) |
										WASM_SYM_BINDING_LOCAL | WASM_SYM_VISIBILITY_HIDDEN;
									localizedCount++;
								}
							}
							symParts.push(
								buf.subarray(symStart, flagsPos),
								writeUleb(newFlags),
								buf.subarray(flagsEnd, r),
							);
						}
						const newSubBody = Buffer.concat(symParts);
						subParts.push(Buffer.from([subId]), writeUleb(newSubBody.length), newSubBody);
					} else {
						subParts.push(buf.subarray(subStart, subEnd));
					}
				}
				const newSecBody = Buffer.concat(subParts);
				parts.push(Buffer.from([0]), writeUleb(newSecBody.length), newSecBody);
				p = bodyEnd;
				continue;
			}
		}
		parts.push(buf.subarray(secStart, bodyEnd));
		p = bodyEnd;
	}
	if (!sawLinking) throw new Error("input is not a relocatable wasm object (no linking section)");
	return {
		bytes: Buffer.concat(parts),
		localizedCount,
		kept,
		undefinedSyms,
		strongUndefinedSyms,
		weakUndefinedSyms,
		initFuncCount,
		ctorNames,
	};
}

/** Generate wasm64 assembly defining `__uk_run_user_ctors` calling each deferred ctor in order. */
export function generateUserCtorsAsm(ctorNames) {
	const lines = [
		"\t.section\t.text.__uk_run_user_ctors,\"\",@",
		"\t.globl\t__uk_run_user_ctors",
		"\t.type\t__uk_run_user_ctors,@function",
	];
	for (const name of new Set(ctorNames)) {
		lines.push(`\t.functype\t${name} () -> ()`);
	}
	lines.push("__uk_run_user_ctors:");
	lines.push("\t.functype\t__uk_run_user_ctors () -> ()");
	for (const name of ctorNames) {
		lines.push(`\tcall\t${name}`);
	}
	lines.push("\tend_function\n");
	return lines.join("\n");
}

if (import.meta.url === `file://${process.argv[1]}`) {
	const [, , inPath, outPath, ...keepArgs] = process.argv;
	if (!inPath || !outPath) {
		console.error("usage: localize-wasm-obj.mjs <in.o> <out.o> [keep_sym...]");
		process.exit(2);
	}
	const keep = new Set(keepArgs.length ? keepArgs : ["kw_unikernel_entry"]);
	const res = localizeWasmObject(readFileSync(inPath), keep);
	writeFileSync(outPath, res.bytes);
	console.log(`localized ${res.localizedCount} symbols, kept [${res.kept.join(", ")}]` +
		(res.initFuncCount ? `, ${res.initFuncCount} deferred ctors` : ""));
}
