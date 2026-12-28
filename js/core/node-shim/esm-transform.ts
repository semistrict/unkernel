// SPDX-License-Identifier: MIT
// Copyright (C) 2026 rekernel contributors
// High-speed zero-allocation JS/ESM streaming scanner & statement rewriter.
// Accurately transforms arbitrarily minified ESM (Rolldown, Vite, esbuild,
// Effect, TypeScript) into async function bodies with hoisted live-binding
// getters, circular-import safety, import.meta, and dynamic import().
//
// Performance design: never allocates a Token[] array for the file body.
// Scans identifiers/strings/templates/regexes/comments in-place with integer
// charCodeAt loops, only slicing tokens inside actual `import` / `export`
// statements, and applies edits in a single forward O(n) pass.

const PREV_REGEX_OK = 0;   // start of file, operator, open delim, or regex-preceding keyword
const PREV_EXPR_END = 1;   // identifier, number, string, template, regex, ), ], ++, --
const PREV_DOT = 2;        // immediately after `.` (member property access)
const PREV_METHOD_MOD = 3; // after async/static/get/set (possible method name `import()`)

interface MiniTok {
	kind: 0 | 1 | 2; // 0=id, 1=str, 2=punct
	value: string;
	start: number;
	end: number;
	lineBreakBefore: boolean;
}

interface Edit {
	start: number;
	end: number;
	text: string;
}

function isIdStart(ch: number): boolean {
	return (ch >= 65 && ch <= 90) || (ch >= 97 && ch <= 122) || ch === 95 || ch === 36 || ch >= 0x80;
}

function isIdPart(ch: number): boolean {
	return (ch >= 97 && ch <= 122) || (ch >= 65 && ch <= 90) || (ch >= 48 && ch <= 57) || ch === 95 || ch === 36 || ch >= 0x80;
}

/** Allocation-free check for keywords that allow a regex literal immediately after them. */
function isRegexPrecedingKeyword(src: string, start: number, len: number): boolean {
	const c0 = src.charCodeAt(start);
	switch (len) {
		case 2:
			return (c0 === 105 && src.charCodeAt(start + 1) === 110) // in
				|| (c0 === 111 && src.charCodeAt(start + 1) === 102) // of
				|| (c0 === 100 && src.charCodeAt(start + 1) === 111); // do
		case 3:
			return c0 === 110 && src.charCodeAt(start + 1) === 101 && src.charCodeAt(start + 2) === 119; // new
		case 4:
			return (c0 === 99 && src.startsWith("case", start))
				|| (c0 === 118 && src.startsWith("void", start))
				|| (c0 === 101 && src.startsWith("else", start));
		case 5:
			return (c0 === 116 && src.startsWith("throw", start))
				|| (c0 === 121 && src.startsWith("yield", start))
				|| (c0 === 97 && src.startsWith("await", start));
		case 6:
			return (c0 === 114 && src.startsWith("return", start))
				|| (c0 === 100 && src.startsWith("delete", start))
				|| (c0 === 116 && src.startsWith("typeof", start))
				|| (c0 === 101 && src.startsWith("export", start));
		case 7:
			return c0 === 100 && src.startsWith("default", start);
		case 10:
			return c0 === 105 && src.startsWith("instanceof", start);
		default:
			return false;
	}
}

/**
 * Whether the `{` at `pos` opens a block (or a function or class body) rather than an object
 * literal. A `/` after the matching `}` starts a regex after a block, and divides after an object.
 */
function opensBlock(src: string, pos: number, prev: number): boolean {
	if (prev === PREV_EXPR_END) return true; // `)`, a name, `try`
	let i = pos - 1;
	while (i >= 0 && src.charCodeAt(i) <= 32) i--;
	if (i < 0) return true;
	const c = src.charCodeAt(i);
	if (c === 41 || c === 59 || c === 125) return true; // ) ; }
	if (c === 123) return src.charCodeAt(i - 1) !== 36; // { but not ${
	if (c === 62) return src.charCodeAt(i - 1) === 61; // =>
	if (!isIdPart(c)) return false;
	const start = src.startsWith("else", i - 3) ? i - 3 : src.startsWith("do", i - 1) ? i - 1 : -1;
	return start >= 0 && !isIdPart(src.charCodeAt(start - 1));
}

/** Whether the `(` at `pos` holds the condition of a statement, which a regex may directly follow. */
function opensCondition(src: string, pos: number): boolean {
	let end = pos;
	while (end > 0 && src.charCodeAt(end - 1) <= 32) end--;
	let start = end;
	while (start > 0 && isIdPart(src.charCodeAt(start - 1))) start--;
	if (src.charCodeAt(start - 1) === 46) return false;
	const word = end - start > 5 ? "" : src.slice(start, end);
	return word === "if" || word === "for" || word === "while" || word === "with"
		|| (word === "await" && opensCondition(src, start));
}

function isMethodModifier(src: string, start: number, len: number): boolean {
	const c0 = src.charCodeAt(start);
	if (len === 3) return (c0 === 103 && src.startsWith("get", start)) || (c0 === 115 && src.startsWith("set", start));
	if (len === 5) return c0 === 97 && src.startsWith("async", start);
	if (len === 6) return c0 === 115 && src.startsWith("static", start);
	return false;
}

function unquoteStr(raw: string): string {
	try {
		if (raw.charCodeAt(0) === 34) return JSON.parse(raw) as string;
		if (raw.charCodeAt(0) === 39) {
			return raw.slice(1, -1).replace(/\\(.)/g, (_m, c) => (c === "n" ? "\n" : c === "r" ? "\r" : c === "t" ? "\t" : c));
		}
	} catch {
		// fall through
	}
	return raw.slice(1, -1);
}

/** Skip whitespace and comments starting at `pos`, returning `{ pos, lineBreak }`. */
function skipTrivia(src: string, pos: number): { pos: number; lineBreak: boolean } {
	const len = src.length;
	let i = pos;
	let lb = false;
	while (i < len) {
		const c = src.charCodeAt(i);
		if (c === 32 || c === 9 || c === 11 || c === 12 || c === 0xa0) { i++; continue; }
		if (c === 10 || c === 13 || c === 0x2028 || c === 0x2029) { lb = true; i++; continue; }
		if (c === 47 && i + 1 < len) {
			const n = src.charCodeAt(i + 1);
			if (n === 47) {
				const nl = src.indexOf("\n", i + 2);
				i = nl < 0 ? len : nl + 1;
				lb = true;
				continue;
			}
			if (n === 42) {
				const end = src.indexOf("*/", i + 2);
				if (end < 0) { i = len; break; }
				const nl = src.indexOf("\n", i + 2);
				if (nl >= 0 && nl < end) lb = true;
				i = end + 2;
				continue;
			}
		}
		break;
	}
	return { pos: i, lineBreak: lb };
}

/** Read a single token at/after `pos` (only called inside `import`/`export` statements). */
function readOneTok(src: string, pos: number): MiniTok | null {
	const { pos: start, lineBreak } = skipTrivia(src, pos);
	const len = src.length;
	if (start >= len) return null;
	let i = start;
	const c = src.charCodeAt(i);

	if (c === 34 || c === 39) {
		i++;
		while (i < len) {
			const ch = src.charCodeAt(i++);
			if (ch === 92) { i++; continue; }
			if (ch === c) break;
		}
		return { kind: 1, value: src.slice(start, i), start, end: i, lineBreakBefore: lineBreak };
	}
	if (isIdStart(c)) {
		i++;
		while (i < len && isIdPart(src.charCodeAt(i))) i++;
		return { kind: 0, value: src.slice(start, i), start, end: i, lineBreakBefore: lineBreak };
	}
	if (c === 46 && src.charCodeAt(i + 1) === 46 && src.charCodeAt(i + 2) === 46) {
		return { kind: 2, value: "...", start, end: i + 3, lineBreakBefore: lineBreak };
	}
	return { kind: 2, value: src[i]!, start, end: i + 1, lineBreakBefore: lineBreak };
}

/** Skip optional `with { ... }` / `assert { ... }` and trailing `;`, returning end byte offset. */
function skipImportAttrsAndSemi(src: string, pos: number): number {
	let endPos = pos;
	const t = readOneTok(src, pos);
	if (t && t.kind === 0 && (t.value === "with" || t.value === "assert")) {
		const t2 = readOneTok(src, t.end);
		if (t2 && t2.value === "{") {
			let cur = t2.end;
			let d = 1;
			while (cur < src.length && d > 0) {
				const tk = readOneTok(src, cur);
				if (!tk) break;
				if (tk.value === "{") d++;
				else if (tk.value === "}") d--;
				cur = tk.end;
			}
			endPos = cur;
		}
	}
	const semi = readOneTok(src, endPos);
	if (semi && semi.value === ";") return semi.end;
	return endPos;
}

/** Skip an initializer expression inside `export const a = <expr>, b = <expr>;` cleanly. */
function skipInitializerExpr(src: string, pos: number, stop1: number, stop2: number): number {
	const len = src.length;
	let i = pos;
	let br = 0, pa = 0, bk = 0;
	let prev = PREV_REGEX_OK;
	const tplStack: number[] = [];
	const blocks: boolean[] = [];
	const conditions: boolean[] = [];

	while (i < len) {
		const c = src.charCodeAt(i);
		if (c === 32 || c === 9 || c === 11 || c === 12 || c === 0xa0) { i++; continue; }
		if (c === 10 || c === 13 || c === 0x2028 || c === 0x2029) {
			i++;
			if (br === 0 && pa === 0 && bk === 0 && stop2 === 59) {
				const peek = skipTrivia(src, i);
				const p = peek.pos;
				if (
					src.startsWith("export", p) || src.startsWith("import", p) ||
					src.startsWith("const", p) || src.startsWith("let", p) || src.startsWith("var", p) ||
					src.startsWith("function", p) || src.startsWith("class", p) || src.startsWith("async", p)
				) {
					const after = p + (
						src.startsWith("function", p) ? 8 :
						src.startsWith("export", p) || src.startsWith("import", p) ? 6 :
						src.startsWith("const", p) || src.startsWith("class", p) || src.startsWith("async", p) ? 5 : 3
					);
					if (after >= len || !isIdPart(src.charCodeAt(after))) return p;
				}
			}
			continue;
		}
		// Comments
		if (c === 47 && i + 1 < len) {
			const n = src.charCodeAt(i + 1);
			if (n === 47) { const nl = src.indexOf("\n", i + 2); i = nl < 0 ? len : nl; continue; }
			if (n === 42) { const end = src.indexOf("*/", i + 2); i = end < 0 ? len : end + 2; continue; }
		}
		if (br === 0 && pa === 0 && bk === 0 && (c === stop1 || c === stop2 || c === 59)) {
			return i;
		}
		// String
		if (c === 34 || c === 39) {
			i++;
			while (i < len) {
				const ch = src.charCodeAt(i++);
				if (ch === 92) { i++; continue; }
				if (ch === c) break;
			}
			prev = PREV_EXPR_END;
			continue;
		}
		// Template literal
		if (c === 96 || (c === 125 && tplStack.length > 0 && tplStack[tplStack.length - 1] === 0)) {
			if (c === 125) { tplStack.pop(); br--; }
			i++;
			while (i < len) {
				const ch = src.charCodeAt(i);
				if (ch === 92) { i += 2; continue; }
				if (ch === 96) { i++; prev = PREV_EXPR_END; break; }
				if (ch === 36 && src.charCodeAt(i + 1) === 123) {
					i += 2;
					tplStack.push(0);
					br++;
					prev = PREV_REGEX_OK;
					break;
				}
				i++;
			}
			continue;
		}
		// Regex
		if (c === 47 && prev === PREV_REGEX_OK) {
			i++;
			let inClass = false;
			while (i < len) {
				const ch = src.charCodeAt(i++);
				if (ch === 92) { i++; continue; }
				if (ch === 91) { inClass = true; continue; }
				if (ch === 93) { inClass = false; continue; }
				if (ch === 47 && !inClass) break;
				if (ch === 10 || ch === 13) break;
			}
			while (i < len && isIdPart(src.charCodeAt(i))) i++;
			prev = PREV_EXPR_END;
			continue;
		}
		if (isIdStart(c)) {
			const s = i++;
			while (i < len && isIdPart(src.charCodeAt(i))) i++;
			prev = isRegexPrecedingKeyword(src, s, i - s) ? PREV_REGEX_OK : PREV_EXPR_END;
			continue;
		}
		if (c >= 48 && c <= 57) {
			i++;
			while (i < len) {
				const ch = src.charCodeAt(i);
				if ((ch >= 48 && ch <= 57) || (ch >= 65 && ch <= 90) || (ch >= 97 && ch <= 122) || ch === 95 || ch === 46) {
					i++;
					if ((ch === 101 || ch === 69) && (src.charCodeAt(i) === 43 || src.charCodeAt(i) === 45)) i++;
				} else break;
			}
			prev = PREV_EXPR_END;
			continue;
		}
		if (c === 123) { br++; blocks.push(opensBlock(src, i, prev)); if (tplStack.length > 0) tplStack[tplStack.length - 1]!++; prev = PREV_REGEX_OK; i++; continue; }
		if (c === 125) { br--; if (tplStack.length > 0) tplStack[tplStack.length - 1]!--; prev = blocks.pop() ? PREV_REGEX_OK : PREV_EXPR_END; i++; continue; }
		if (c === 40) { pa++; conditions.push(opensCondition(src, i)); prev = PREV_REGEX_OK; i++; continue; }
		if (c === 41) { pa--; prev = conditions.pop() ? PREV_REGEX_OK : PREV_EXPR_END; i++; continue; }
		if (c === 91) { bk++; prev = PREV_REGEX_OK; i++; continue; }
		if (c === 93) { bk--; prev = PREV_EXPR_END; i++; continue; }
		if (c === 46) { prev = PREV_DOT; i++; continue; }
		prev = PREV_REGEX_OK;
		i++;
	}
	return i;
}

/** Extract bound identifier names from `export const/let/var ...` starting right after keyword. */
function collectVarDeclNamesAt(src: string, startPos: number): string[] {
	const names: string[] = [];
	let pos = startPos;

	const parsePattern = (): void => {
		const t = readOneTok(src, pos);
		if (!t) return;
		if (t.kind === 0) {
			names.push(t.value);
			pos = t.end;
			return;
		}
		if (t.value === "{") {
			pos = t.end;
			for (;;) {
				const cur = readOneTok(src, pos);
				if (!cur || cur.value === "}") { if (cur) pos = cur.end; return; }
				if (cur.value === "...") {
					pos = cur.end;
					parsePattern();
				} else if (cur.value === "[") {
					pos = skipInitializerExpr(src, cur.end, 93 /* ] */, 93) + 1;
					const col = readOneTok(src, pos);
					if (col && col.value === ":") { pos = col.end; parsePattern(); }
				} else {
					pos = cur.end;
					const col = readOneTok(src, pos);
					if (col && col.value === ":") {
						pos = col.end;
						parsePattern();
					} else if (cur.kind === 0) {
						names.push(cur.value);
					}
				}
				const eq = readOneTok(src, pos);
				if (eq && eq.value === "=") {
					pos = skipInitializerExpr(src, eq.end, 44 /* , */, 125 /* } */);
				}
				const comma = readOneTok(src, pos);
				if (comma && comma.value === ",") pos = comma.end;
			}
		}
		if (t.value === "[") {
			pos = t.end;
			for (;;) {
				const cur = readOneTok(src, pos);
				if (!cur || cur.value === "]") { if (cur) pos = cur.end; return; }
				if (cur.value === ",") { pos = cur.end; continue; }
				if (cur.value === "...") pos = cur.end;
				parsePattern();
				const eq = readOneTok(src, pos);
				if (eq && eq.value === "=") {
					pos = skipInitializerExpr(src, eq.end, 44 /* , */, 93 /* ] */);
				}
				const comma = readOneTok(src, pos);
				if (comma && comma.value === ",") pos = comma.end;
			}
		}
	};

	for (;;) {
		parsePattern();
		const next = readOneTok(src, pos);
		if (next && next.value === "=") {
			pos = skipInitializerExpr(src, next.end, 44 /* , */, 59 /* ; */);
		}
		const after = readOneTok(src, pos);
		if (after && after.value === ",") {
			pos = after.end;
			continue;
		}
		break;
	}
	return names;
}

/** Quick zero-alloc detection of whether a module contains static ES import/export syntax. */
export function hasStaticEsmSyntax(src: string): boolean {
	// Fast negative rejection via C++ SIMD indexOf
	if (src.indexOf("import") < 0 && src.indexOf("export") < 0) return false;
	const len = src.length;
	let i = 0;
	if (src.charCodeAt(0) === 0xfeff) i = 1;
	if (src.startsWith("#!", i)) {
		const nl = src.indexOf("\n", i);
		i = nl < 0 ? len : nl + 1;
	}
	let depth = 0;
	let prev = PREV_REGEX_OK;
	const tplStack: number[] = [];
	const blocks: boolean[] = [];
	const conditions: boolean[] = [];

	while (i < len) {
		const c = src.charCodeAt(i);
		if (c <= 32) { i++; continue; }
		if (c === 47 && i + 1 < len) {
			const n = src.charCodeAt(i + 1);
			if (n === 47) { const nl = src.indexOf("\n", i + 2); i = nl < 0 ? len : nl + 1; continue; }
			if (n === 42) { const end = src.indexOf("*/", i + 2); i = end < 0 ? len : end + 2; continue; }
		}
		if (c === 34 || c === 39) {
			i++;
			while (i < len) {
				const ch = src.charCodeAt(i++);
				if (ch === 92) { i++; continue; }
				if (ch === c) break;
			}
			prev = PREV_EXPR_END;
			continue;
		}
		if (c === 96 || (c === 125 && tplStack.length > 0 && tplStack[tplStack.length - 1] === 0)) {
			if (c === 125) { tplStack.pop(); if (depth > 0) depth--; }
			i++;
			while (i < len) {
				const ch = src.charCodeAt(i);
				if (ch === 92) { i += 2; continue; }
				if (ch === 96) { i++; prev = PREV_EXPR_END; break; }
				if (ch === 36 && src.charCodeAt(i + 1) === 123) {
					i += 2;
					tplStack.push(0);
					depth++;
					prev = PREV_REGEX_OK;
					break;
				}
				i++;
			}
			continue;
		}
		if (c === 47 && prev === PREV_REGEX_OK) {
			i++;
			let inClass = false;
			while (i < len) {
				const ch = src.charCodeAt(i++);
				if (ch === 92) { i++; continue; }
				if (ch === 91) { inClass = true; continue; }
				if (ch === 93) { inClass = false; continue; }
				if (ch === 47 && !inClass) break;
				if (ch === 10 || ch === 13) break;
			}
			while (i < len && isIdPart(src.charCodeAt(i))) i++;
			prev = PREV_EXPR_END;
			continue;
		}
		if (isIdStart(c)) {
			const s = i++;
			while (i < len && isIdPart(src.charCodeAt(i))) i++;
			const idLen = i - s;
			if (depth === 0 && prev !== PREV_DOT && idLen === 5 && c === 97 && src.startsWith("await", s)) {
				const nt = readOneTok(src, i);
				if (nt && nt.value === "import") return true;
			}
			if (depth === 0 && prev !== PREV_DOT && idLen === 6) {
				if (c === 105 && src.startsWith("import", s)) {
					const nt = readOneTok(src, i);
					if (nt && nt.value !== "(" && nt.value !== "." && (nt.kind === 1 || nt.value === "*" || nt.value === "{" || nt.kind === 0)) {
						return true;
					}
				} else if (c === 101 && src.startsWith("export", s)) {
					const nt = readOneTok(src, i);
					if (nt && (nt.value === "{" || nt.value === "*" || nt.value === "default" ||
						nt.value === "const" || nt.value === "let" || nt.value === "var" ||
						nt.value === "function" || nt.value === "async" || nt.value === "class")) {
						return true;
					}
				}
			}
			prev = isRegexPrecedingKeyword(src, s, idLen) ? PREV_REGEX_OK : PREV_EXPR_END;
			continue;
		}
		if (c >= 48 && c <= 57) {
			i++;
			while (i < len) {
				const ch = src.charCodeAt(i);
				if ((ch >= 48 && ch <= 57) || (ch >= 65 && ch <= 90) || (ch >= 97 && ch <= 122) || ch === 95 || ch === 46) {
					i++;
					if ((ch === 101 || ch === 69) && (src.charCodeAt(i) === 43 || src.charCodeAt(i) === 45)) i++;
				} else break;
			}
			prev = PREV_EXPR_END;
			continue;
		}
		if (c === 123 || c === 40 || c === 91) {
			depth++;
			if (c === 123 && tplStack.length > 0) tplStack[tplStack.length - 1]!++;
			if (c === 123) blocks.push(opensBlock(src, i, prev));
			else if (c === 40) conditions.push(opensCondition(src, i));
			prev = PREV_REGEX_OK;
			i++;
			continue;
		}
		if (c === 125 || c === 41 || c === 93) {
			if (depth > 0) depth--;
			if (c === 125 && tplStack.length > 0) tplStack[tplStack.length - 1]!--;
			prev = (c === 125 && blocks.pop()) || (c === 41 && conditions.pop()) ? PREV_REGEX_OK : PREV_EXPR_END;
			i++;
			continue;
		}
		if (c === 46) {
			if (src.charCodeAt(i + 1) === 46 && src.charCodeAt(i + 2) === 46) {
				prev = PREV_REGEX_OK;
				i += 3;
				continue;
			}
			const n = src.charCodeAt(i + 1);
			if (n >= 48 && n <= 57) {
				i += 2;
				while (i < len) {
					const ch = src.charCodeAt(i);
					if ((ch >= 48 && ch <= 57) || ch === 101 || ch === 69 || ch === 95) {
						i++;
						if ((ch === 101 || ch === 69) && (src.charCodeAt(i) === 43 || src.charCodeAt(i) === 45)) i++;
					} else break;
				}
				prev = PREV_EXPR_END;
				continue;
			}
			prev = PREV_DOT;
			i++;
			continue;
		}
		if ((c === 43 && src.charCodeAt(i + 1) === 43) || (c === 45 && src.charCodeAt(i + 1) === 45)) {
			prev = PREV_EXPR_END;
			i += 2;
			continue;
		}
		prev = PREV_REGEX_OK;
		i++;
	}
	return false;
}

/**
 * Transform an ES module source string into an async-function body using:
 *   - `__esm_import__(spec)` for static imports
 *   - `__dynamic_import__(spec)` for dynamic `import(...)`
 *   - `__esm_exports__` with hoisted `Object.defineProperty` live-binding getters
 *   - `__import_meta__` for `import.meta`
 *   - `__esm_def__(mod)`, `__esm_star__(dst, src)`, `__esm_reexport__(dst, src, pairs)`
 */
export function transformEsmSource(src: string, dynamicImportOnly = false): string {
	if (dynamicImportOnly && !src.includes("import")) return src;
	const len = src.length;
	const edits: Edit[] = [];
	const hoistedGetters: Array<[string, string]> = [];
	let importSeq = 0;

	let i = 0;
	if (src.charCodeAt(0) === 0xfeff) i = 1;
	if (src.startsWith("#!", i)) {
		const nl = src.indexOf("\n", i);
		i = nl < 0 ? len : nl;
		edits.push({ start: 0, end: i, text: "" });
	} else if (i > 0) {
		edits.push({ start: 0, end: i, text: "" });
	}

	// Fast exit if no `import` or `export` keyword exists anywhere in the file
	if (src.indexOf("import", i) < 0 && src.indexOf("export", i) < 0) {
		return edits.length === 0 ? src : src.slice(edits[0]!.end);
	}

	let depth = 0;
	let prev = PREV_REGEX_OK;
	const tplStack: number[] = [];
	const blocks: boolean[] = [];
	const conditions: boolean[] = [];

	while (i < len) {
		const c = src.charCodeAt(i);
		// Fast whitespace skip
		if (c <= 32) { i++; continue; }

		// Comments
		if (c === 47 && i + 1 < len) {
			const n = src.charCodeAt(i + 1);
			if (n === 47) {
				const nl = src.indexOf("\n", i + 2);
				i = nl < 0 ? len : nl + 1;
				continue;
			}
			if (n === 42) {
				const end = src.indexOf("*/", i + 2);
				i = end < 0 ? len : end + 2;
				continue;
			}
		}

		// String literal
		if (c === 34 || c === 39) {
			i++;
			while (i < len) {
				const ch = src.charCodeAt(i++);
				if (ch === 92) { i++; continue; }
				if (ch === c) break;
			}
			prev = PREV_EXPR_END;
			continue;
		}

		// Template literal start or continuation after ${...}
		if (c === 96 || (c === 125 && tplStack.length > 0 && tplStack[tplStack.length - 1] === 0)) {
			if (c === 125) {
				tplStack.pop();
				if (depth > 0) depth--;
			}
			i++;
			while (i < len) {
				const ch = src.charCodeAt(i);
				if (ch === 92) { i += 2; continue; }
				if (ch === 96) { i++; prev = PREV_EXPR_END; break; }
				if (ch === 36 && src.charCodeAt(i + 1) === 123) {
					i += 2;
					tplStack.push(0);
					depth++;
					prev = PREV_REGEX_OK;
					break;
				}
				i++;
			}
			continue;
		}

		// Regex literal
		if (c === 47 && prev === PREV_REGEX_OK) {
			i++;
			let inClass = false;
			while (i < len) {
				const ch = src.charCodeAt(i++);
				if (ch === 92) { i++; continue; }
				if (ch === 91) { inClass = true; continue; }
				if (ch === 93) { inClass = false; continue; }
				if (ch === 47 && !inClass) break;
				if (ch === 10 || ch === 13) break;
			}
			while (i < len && isIdPart(src.charCodeAt(i))) i++;
			prev = PREV_EXPR_END;
			continue;
		}

		// Identifier / keyword
		if (isIdStart(c)) {
			const start = i++;
			while (i < len && isIdPart(src.charCodeAt(i))) i++;
			const idLen = i - start;

			if (idLen === 6 && prev !== PREV_DOT) {
				// `import` (any depth for import.meta / import(), top-level for static import)
				if (c === 105 && src.startsWith("import", start)) {
					const t1 = readOneTok(src, i);
					if (!dynamicImportOnly && t1 && t1.value === ".") {
						const t2 = readOneTok(src, t1.end);
						if (t2 && t2.kind === 0 && t2.value === "meta") {
							edits.push({ start, end: t2.end, text: "__import_meta__" });
							i = t2.end;
							prev = PREV_EXPR_END;
							continue;
						}
					} else if (t1 && t1.value === "(") {
						if (prev !== PREV_METHOD_MOD) {
							edits.push({ start, end: i, text: "__dynamic_import__" });
						}
						prev = PREV_EXPR_END;
						continue;
					} else if (!dynamicImportOnly && depth === 0 && t1) {
						// Side-effect: import "spec"
						if (t1.kind === 1) {
							const spec = unquoteStr(t1.value);
							const endPos = skipImportAttrsAndSemi(src, t1.end);
							edits.push({ start, end: endPos, text: `await __esm_import__(${JSON.stringify(spec)});` });
							i = endPos;
							prev = PREV_REGEX_OK;
							continue;
						}

						let cur = i;
						let defName: string | null = null;
						let nsName: string | null = null;
						const named: Array<[string, string]> = [];

						let tk = t1;
						if (tk.kind === 0 && tk.value !== "from") {
							defName = tk.value;
							cur = tk.end;
							tk = readOneTok(src, cur)!;
							if (tk && tk.value === ",") {
								cur = tk.end;
								tk = readOneTok(src, cur)!;
							}
						}
						if (tk && tk.value === "*") {
							const tAs = readOneTok(src, tk.end);
							const tNs = tAs ? readOneTok(src, tAs.end) : null;
							if (tAs?.value === "as" && tNs?.kind === 0) {
								nsName = tNs.value;
								cur = tNs.end;
								tk = readOneTok(src, cur)!;
							}
						} else if (tk && tk.value === "{") {
							cur = tk.end;
							for (;;) {
								const imp = readOneTok(src, cur);
								if (!imp || imp.value === "}") { if (imp) cur = imp.end; break; }
								const impName = imp.kind === 1 ? unquoteStr(imp.value) : imp.value;
								cur = imp.end;
								let localName = impName;
								const maybeAs = readOneTok(src, cur);
								if (maybeAs && maybeAs.kind === 0 && maybeAs.value === "as") {
									const loc = readOneTok(src, maybeAs.end)!;
									localName = loc.value;
									cur = loc.end;
								}
								named.push([impName, localName]);
								const comma = readOneTok(src, cur);
								if (comma && comma.value === ",") cur = comma.end;
							}
							tk = readOneTok(src, cur)!;
						}

						if (tk && tk.kind === 0 && tk.value === "from") {
							const specTok = readOneTok(src, tk.end);
							if (specTok && specTok.kind === 1) {
								const spec = unquoteStr(specTok.value);
								const endPos = skipImportAttrsAndSemi(src, specTok.end);
								const tmp = nsName ?? `__imp_${++importSeq}`;
								let code = `const ${tmp}=await __esm_import__(${JSON.stringify(spec)});`;
								if (defName) code += `const ${defName}=__esm_def__(${tmp});`;
								if (named.length > 0) {
									code += `const ${named.map(([imp, loc]) => `${loc}=${tmp}[${JSON.stringify(imp)}]`).join(",")};`;
								}
								edits.push({ start, end: endPos, text: code });
								i = endPos;
								prev = PREV_REGEX_OK;
								continue;
							}
						}
					}
				} else if (!dynamicImportOnly && depth === 0 && c === 101 && src.startsWith("export", start)) {
					// Top-level `export`
					const t1 = readOneTok(src, i);
					if (t1) {
						if (t1.value === "*") {
							let cur = t1.end;
							let nsName: string | null = null;
							let tk = readOneTok(src, cur);
							if (tk && tk.kind === 0 && tk.value === "as") {
								const tNs = readOneTok(src, tk.end)!;
								nsName = tNs.kind === 1 ? unquoteStr(tNs.value) : tNs.value;
								cur = tNs.end;
								tk = readOneTok(src, cur);
							}
							if (tk && tk.kind === 0 && tk.value === "from") {
								const specTok = readOneTok(src, tk.end);
								if (specTok && specTok.kind === 1) {
									const spec = unquoteStr(specTok.value);
									const endPos = skipImportAttrsAndSemi(src, specTok.end);
									const code = nsName
										? `__esm_exports__[${JSON.stringify(nsName)}]=await __esm_import__(${JSON.stringify(spec)});`
										: `__esm_star__(__esm_exports__,await __esm_import__(${JSON.stringify(spec)}));`;
									edits.push({ start, end: endPos, text: code });
									i = endPos;
									prev = PREV_REGEX_OK;
									continue;
								}
							}
						} else if (t1.value === "{") {
							let cur = t1.end;
							const specs: Array<[string, string]> = [];
							for (;;) {
								const loc = readOneTok(src, cur);
								if (!loc || loc.value === "}") { if (loc) cur = loc.end; break; }
								const locName = loc.kind === 1 ? unquoteStr(loc.value) : loc.value;
								cur = loc.end;
								let expName = locName;
								const maybeAs = readOneTok(src, cur);
								if (maybeAs && maybeAs.kind === 0 && maybeAs.value === "as") {
									const expTok = readOneTok(src, maybeAs.end)!;
									expName = expTok.kind === 1 ? unquoteStr(expTok.value) : expTok.value;
									cur = expTok.end;
								}
								specs.push([locName, expName]);
								const comma = readOneTok(src, cur);
								if (comma && comma.value === ",") cur = comma.end;
							}
							const afterBrace = readOneTok(src, cur);
							if (afterBrace && afterBrace.kind === 0 && afterBrace.value === "from") {
								const specTok = readOneTok(src, afterBrace.end);
								if (specTok && specTok.kind === 1) {
									const spec = unquoteStr(specTok.value);
									const endPos = skipImportAttrsAndSemi(src, specTok.end);
									edits.push({
										start,
										end: endPos,
										text: `__esm_reexport__(__esm_exports__,await __esm_import__(${JSON.stringify(spec)}),${JSON.stringify(specs)});`,
									});
									i = endPos;
									prev = PREV_REGEX_OK;
									continue;
								}
							} else {
								const endPos = afterBrace && afterBrace.value === ";" ? afterBrace.end : cur;
								for (const [loc, exp] of specs) hoistedGetters.push([exp, loc]);
								edits.push({ start, end: endPos, text: "" });
								i = endPos;
								prev = PREV_REGEX_OK;
								continue;
							}
						} else if (t1.kind === 0 && t1.value === "default") {
							const t2 = readOneTok(src, t1.end);
							if (t2 && (t2.value === "function" || t2.value === "class" || (t2.value === "async" && readOneTok(src, t2.end)?.value === "function"))) {
								let cur = t2.value === "async" ? readOneTok(src, t2.end)!.end : t2.end;
								let tName = readOneTok(src, cur);
								if (tName && tName.value === "*") { cur = tName.end; tName = readOneTok(src, cur); }
								if (tName && tName.kind === 0) {
									hoistedGetters.push(["default", tName.value]);
									edits.push({ start, end: t1.end, text: "" });
									i = t1.end;
									prev = PREV_REGEX_OK;
									continue;
								}
							}
							edits.push({ start, end: t1.end, text: "__esm_exports__.default=" });
							i = t1.end;
							prev = PREV_REGEX_OK;
							continue;
						} else if (
							(t1.kind === 0 && (t1.value === "function" || t1.value === "class")) ||
							(t1.kind === 0 && t1.value === "async" && readOneTok(src, t1.end)?.value === "function")
						) {
							let cur = t1.value === "async" ? readOneTok(src, t1.end)!.end : t1.end;
							let tName = readOneTok(src, cur);
							if (tName && tName.value === "*") { cur = tName.end; tName = readOneTok(src, cur); }
							if (tName && tName.kind === 0) hoistedGetters.push([tName.value, tName.value]);
							edits.push({ start, end: i, text: "" });
							prev = PREV_REGEX_OK;
							continue;
						} else if (t1.kind === 0 && (t1.value === "const" || t1.value === "let" || t1.value === "var")) {
							const names = collectVarDeclNamesAt(src, t1.end);
							for (const n of names) hoistedGetters.push([n, n]);
							edits.push({ start, end: i, text: "" });
							prev = PREV_REGEX_OK;
							continue;
						}
					}
				}
			}

			if (isMethodModifier(src, start, idLen)) {
				prev = PREV_METHOD_MOD;
			} else if (isRegexPrecedingKeyword(src, start, idLen)) {
				prev = PREV_REGEX_OK;
			} else {
				prev = PREV_EXPR_END;
			}
			continue;
		}

		// Number literal
		if (c >= 48 && c <= 57) {
			i++;
			while (i < len) {
				const ch = src.charCodeAt(i);
				if ((ch >= 48 && ch <= 57) || (ch >= 65 && ch <= 90) || (ch >= 97 && ch <= 122) || ch === 95 || ch === 46) {
					i++;
					if ((ch === 101 || ch === 69) && (src.charCodeAt(i) === 43 || src.charCodeAt(i) === 45)) i++;
				} else break;
			}
			prev = PREV_EXPR_END;
			continue;
		}

		// Delimiters & punctuators
		if (c === 123 || c === 40 || c === 91) {
			depth++;
			if (c === 123 && tplStack.length > 0) tplStack[tplStack.length - 1]!++;
			if (c === 123) blocks.push(opensBlock(src, i, prev));
			else if (c === 40) conditions.push(opensCondition(src, i));
			prev = PREV_REGEX_OK;
			i++;
			continue;
		}
		if (c === 125 || c === 41 || c === 93) {
			if (depth > 0) depth--;
			if (c === 125 && tplStack.length > 0) tplStack[tplStack.length - 1]!--;
			prev = (c === 125 && blocks.pop()) || (c === 41 && conditions.pop()) ? PREV_REGEX_OK : PREV_EXPR_END;
			i++;
			continue;
		}
		if (c === 46) {
			if (src.charCodeAt(i + 1) === 46 && src.charCodeAt(i + 2) === 46) {
				prev = PREV_REGEX_OK;
				i += 3;
				continue;
			}
			const n = src.charCodeAt(i + 1);
			if (n >= 48 && n <= 57) {
				i += 2;
				while (i < len) {
					const ch = src.charCodeAt(i);
					if ((ch >= 48 && ch <= 57) || ch === 101 || ch === 69 || ch === 95) {
						i++;
						if ((ch === 101 || ch === 69) && (src.charCodeAt(i) === 43 || src.charCodeAt(i) === 45)) i++;
					} else break;
				}
				prev = PREV_EXPR_END;
				continue;
			}
			prev = PREV_DOT;
			i++;
			continue;
		}
		if ((c === 43 && src.charCodeAt(i + 1) === 43) || (c === 45 && src.charCodeAt(i + 1) === 45)) {
			prev = PREV_EXPR_END;
			i += 2;
			continue;
		}
		prev = PREV_REGEX_OK;
		i++;
	}

	// Single-pass O(n) assembly (edits are already in strictly ascending order)
	const parts: string[] = [];
	if (hoistedGetters.length > 0) {
		const seen = new Set<string>();
		for (const [exp, loc] of hoistedGetters) {
			if (seen.has(exp)) continue;
			seen.add(exp);
			parts.push(`Object.defineProperty(__esm_exports__,${JSON.stringify(exp)},{enumerable:true,configurable:true,get(){return ${loc}}});`);
		}
		parts.push("\n");
	}
	let cursor = 0;
	for (let k = 0; k < edits.length; k++) {
		const e = edits[k]!;
		if (e.start > cursor) parts.push(src.slice(cursor, e.start));
		if (e.text) parts.push(e.text);
		cursor = e.end;
	}
	if (cursor < len) parts.push(src.slice(cursor));
	return parts.length === 1 ? parts[0]! : parts.join("");
}
