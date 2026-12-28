// SPDX-License-Identifier: MIT
// Copyright (C) 2026 rekernel contributors
// Zero-dependency, line-preserving TypeScript type-stripper (Node 22+/24+/26
// erasableSyntaxOnly semantics) for running .ts/.mts/.cts scripts directly in
// the host-JS Node.js shim (e.g., `node scripts/dev.ts`, `vite.config.ts`).

type TokKind = "ident" | "num" | "str" | "tpl" | "regex" | "punct";

interface Tok {
	kind: TokKind;
	text: string;
	start: number;
	end: number;
	lineBefore: boolean;
}

const REGEX_AFTER_KW = new Set([
	"return", "throw", "case", "in", "of", "typeof", "void", "delete",
	"await", "yield", "new", "else", "do", "instanceof", "export", "default",
]);

const REGEX_AFTER_PUNCT = new Set([
	"(", "[", "{", ",", ";", ":", "=", "!", "&", "|", "?", "~", "+", "-", "*",
	"/", "%", "^", "<", ">", "=>", "&&", "||", "??", "==", "===", "!=", "!==",
	"<=", ">=", "+=", "-=", "*=", "/=", "%=", "**", "**=", "<<", ">>", ">>>",
	"&=", "|=", "^=", "&&=", "||=", "??=", "...",
]);

function isIdentStart(ch: number): boolean {
	return (ch >= 65 && ch <= 90) || (ch >= 97 && ch <= 122) || ch === 95 || ch === 36 || ch >= 128;
}

function isIdentPart(ch: number): boolean {
	return isIdentStart(ch) || (ch >= 48 && ch <= 57);
}

const MULTI_PUNCT = [
	">>>=", "===", "!==", ">>>", "**=", "<<=", ">>=", "&&=", "||=", "??=", "...",
	"=>", "==", "!=", "<=", ">=", "&&", "||", "??", "++", "--", "**", "<<", ">>",
	"+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "?.",
];

function tokenize(src: string): Tok[] {
	const toks: Tok[] = [];
	const n = src.length;
	let i = 0;
	let sawNewline = false;
	const tplBraceDepths: number[] = [];
	let braceDepth = 0;

	const allowRegex = (): boolean => {
		if (toks.length === 0) return true;
		const prev = toks[toks.length - 1]!;
		if (prev.kind === "punct") return REGEX_AFTER_PUNCT.has(prev.text);
		if (prev.kind === "ident") return REGEX_AFTER_KW.has(prev.text);
		return false;
	};

	// Skip shebang
	if (n >= 2 && src[0] === "#" && src[1] === "!") {
		while (i < n && src[i] !== "\n") i++;
	}

	while (i < n) {
		const ch = src.charCodeAt(i);
		// Whitespace
		if (ch === 32 || ch === 9 || ch === 12 || ch === 11 || ch === 13 || ch === 0xfeff) {
			i++;
			continue;
		}
		if (ch === 10) {
			sawNewline = true;
			i++;
			continue;
		}
		// Line comment
		if (ch === 47 && src.charCodeAt(i + 1) === 47) {
			i += 2;
			while (i < n && src.charCodeAt(i) !== 10) i++;
			continue;
		}
		// Block comment
		if (ch === 47 && src.charCodeAt(i + 1) === 42) {
			i += 2;
			while (i < n && !(src.charCodeAt(i) === 42 && src.charCodeAt(i + 1) === 47)) {
				if (src.charCodeAt(i) === 10) sawNewline = true;
				i++;
			}
			i += 2;
			continue;
		}
		// String literal
		if (ch === 34 || ch === 39) {
			const start = i++;
			while (i < n) {
				const c = src.charCodeAt(i);
				if (c === 92) { i += 2; continue; }
				if (c === ch) { i++; break; }
				i++;
			}
			toks.push({ kind: "str", text: src.slice(start, i), start, end: i, lineBefore: sawNewline });
			sawNewline = false;
			continue;
		}
		// Template literal start or continuation after }
		if (ch === 96 || (ch === 125 && tplBraceDepths.length > 0 && tplBraceDepths[tplBraceDepths.length - 1] === braceDepth)) {
			const isCont = ch === 125;
			if (isCont) {
				toks.push({ kind: "punct", text: ")", start: i, end: i, lineBefore: false });
				tplBraceDepths.pop();
				braceDepth--;
			}
			const start = i++;
			let endedWithExpr = false;
			while (i < n) {
				const c = src.charCodeAt(i);
				if (c === 92) { i += 2; continue; }
				if (c === 96) { i++; break; }
				if (c === 36 && src.charCodeAt(i + 1) === 123) {
					i += 2;
					endedWithExpr = true;
					braceDepth++;
					tplBraceDepths.push(braceDepth);
					break;
				}
				i++;
			}
			toks.push({
				kind: "tpl",
				text: src.slice(start, i),
				start,
				end: i,
				lineBefore: sawNewline,
			});
			if (endedWithExpr) {
				// Synthetic marker so expressions inside ${...} know a regex is allowed
				toks.push({ kind: "punct", text: "(", start: i, end: i, lineBefore: false });
			}
			sawNewline = false;
			continue;
		}
		// Regex literal
		if (ch === 47 && allowRegex()) {
			const start = i++;
			let inClass = false;
			while (i < n) {
				const c = src.charCodeAt(i);
				if (c === 92) { i += 2; continue; }
				if (c === 91) { inClass = true; i++; continue; }
				if (c === 93) { inClass = false; i++; continue; }
				if (c === 47 && !inClass) { i++; break; }
				if (c === 10) break;
				i++;
			}
			while (i < n && isIdentPart(src.charCodeAt(i))) i++;
			toks.push({ kind: "regex", text: src.slice(start, i), start, end: i, lineBefore: sawNewline });
			sawNewline = false;
			continue;
		}
		// Number
		if ((ch >= 48 && ch <= 57) || (ch === 46 && src.charCodeAt(i + 1) >= 48 && src.charCodeAt(i + 1) <= 57)) {
			const start = i++;
			while (i < n) {
				const c = src.charCodeAt(i);
				if ((c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c === 95 || c === 46) {
					i++;
				} else if ((c === 43 || c === 45) && (src[i - 1] === "e" || src[i - 1] === "E")) {
					i++;
				} else {
					break;
				}
			}
			toks.push({ kind: "num", text: src.slice(start, i), start, end: i, lineBefore: sawNewline });
			sawNewline = false;
			continue;
		}
		// Private identifier #foo or identifier
		if (isIdentStart(ch) || (ch === 35 && isIdentStart(src.charCodeAt(i + 1)))) {
			const start = i++;
			while (i < n && isIdentPart(src.charCodeAt(i))) i++;
			toks.push({ kind: "ident", text: src.slice(start, i), start, end: i, lineBefore: sawNewline });
			sawNewline = false;
			continue;
		}
		// Punctuator
		let matched = "";
		for (const mp of MULTI_PUNCT) {
			if (src.startsWith(mp, i)) {
				matched = mp;
				break;
			}
		}
		if (!matched) matched = src[i]!;
		if (matched === "{") braceDepth++;
		else if (matched === "}" && braceDepth > 0) braceDepth--;
		toks.push({ kind: "punct", text: matched, start: i, end: i + matched.length, lineBefore: sawNewline });
		i += matched.length;
		sawNewline = false;
	}
	return toks;
}

const STMT_START_PUNCT = new Set([";", "{", "}", ""]);
const TYPE_STOP_KEYWORDS = new Set([
	"const", "let", "var", "function", "class", "interface", "type", "enum",
	"import", "export", "return", "throw", "if", "else", "for", "while", "do",
	"switch", "case", "default", "try", "catch", "finally", "break", "continue",
	"debugger", "declare", "async",
]);

const CLASS_MODIFIERS = new Set([
	"public", "private", "protected", "readonly", "override", "abstract", "declare",
]);

/**
 * Strip TypeScript type annotations and type-only declarations while keeping
 * line numbers intact (erased ranges become spaces + original newlines).
 */
export function stripTypeScriptTypes(src: string): string {
	const toks = tokenize(src);
	const out = src.split("");
	const n = toks.length;

	const erase = (start: number, end: number) => {
		for (let k = start; k < end; k++) {
			const c = out[k];
			if (c !== "\n" && c !== "\r") out[k] = " ";
		}
	};
	/** Erase span including newlines (needed between `)` and `=>` due to JS [no LineTerminator here]). */
	const eraseFlat = (start: number, end: number) => {
		for (let k = start; k < end; k++) out[k] = " ";
	};

	const tok = (idx: number): Tok | undefined => toks[idx];
	const isP = (idx: number, text: string): boolean => idx < n && toks[idx]!.kind === "punct" && toks[idx]!.text === text;
	const isK = (idx: number, text: string): boolean => idx < n && toks[idx]!.kind === "ident" && toks[idx]!.text === text;

	function findMatching(openIdx: number, open: string, close: string): number {
		let depth = 0;
		for (let j = openIdx; j < n; j++) {
			const t = toks[j]!;
			if (t.kind === "punct") {
				if (t.text === open) depth++;
				else if (t.text === close) {
					depth--;
					if (depth === 0) return j;
				}
			}
		}
		return -1;
	}

	/** Find matching `>` for a `<` type parameter / type argument list, handling `>>` / `>>>`. */
	function findMatchingAngle(openIdx: number): number {
		if (!isP(openIdx, "<")) return -1;
		let depth = 0;
		let paren = 0, brack = 0, brace = 0;
		for (let j = openIdx; j < n; j++) {
			const t = toks[j]!;
			if (t.kind === "punct") {
				const s = t.text;
				if (s === "(") paren++;
				else if (s === ")") { if (paren === 0) return -1; paren--; }
				else if (s === "[") brack++;
				else if (s === "]") { if (brack === 0) return -1; brack--; }
				else if (s === "{") brace++;
				else if (s === "}") { if (brace === 0) return -1; brace--; }
				else if (paren === 0 && brack === 0 && brace === 0) {
					if (s === ";") return -1;
					if (s === "<") depth++;
					else if (s === ">") { depth--; if (depth === 0) return j; }
					else if (s === ">>") { depth -= 2; if (depth <= 0) return j; }
					else if (s === ">>>") { depth -= 3; if (depth <= 0) return j; }
					else if (s === "=>") { /* function type inside <> */ }
					else if (s === "&&" || s === "||" || s === "??" || s === "==" || s === "===" || s === "!=" || s === "!==" || s === "<=" || s === ">=") {
						return -1;
					}
				}
			}
		}
		return -1;
	}

	/**
	 * Scan a TypeScript type expression starting at `startIdx`, returning the
	 * index of the first token AFTER the type expression.
	 */
	function scanTypeExpr(startIdx: number, stopAt: Set<string>, stopAtNewlineStmt = false): number {
		let j = startIdx;
		let paren = 0, brack = 0, brace = 0, angle = 0;
		let expectsContinuation = true;

		while (j < n) {
			const t = toks[j]!;
			if (paren === 0 && brack === 0 && brace === 0 && angle === 0) {
				if (t.kind === "punct") {
					if (t.text === "{" && expectsContinuation) {
						// Object type literal `{ a: T }` — do NOT stop here even if `{` is in stopAt!
					} else if (stopAt.has(t.text)) {
						break;
					}
					if (t.text === ")" || t.text === "]" || t.text === "}" || t.text === ";") break;
					// Stop at `=` only if not `=>`
					if (t.text === "=" && stopAt.has("=")) break;
				}
				if (stopAtNewlineStmt && t.lineBefore && !expectsContinuation) {
					if (t.kind === "punct" && (t.text === "|" || t.text === "&" || t.text === "?" || t.text === ":" || t.text === "." || t.text === "=>")) {
						// Multiline union/intersection/conditional continuation
					} else {
						break;
					}
				}
				if (stopAtNewlineStmt && !expectsContinuation && t.kind === "ident" && TYPE_STOP_KEYWORDS.has(t.text) && t.lineBefore) {
					break;
				}
			}

			if (t.kind === "punct") {
				const s = t.text;
				if (s === "(") { paren++; expectsContinuation = true; j++; continue; }
				if (s === ")") { if (paren === 0) break; paren--; expectsContinuation = false; j++; continue; }
				if (s === "[") { brack++; expectsContinuation = true; j++; continue; }
				if (s === "]") { if (brack === 0) break; brack--; expectsContinuation = false; j++; continue; }
				if (s === "{") {
					// If `{` is a function/block body rather than an object type:
					// object types appear when expecting a type (after :, |, &, =, =>, extends, etc.)
					if (paren === 0 && brack === 0 && brace === 0 && angle === 0 && !expectsContinuation && stopAt.has("{")) {
						break;
					}
					brace++;
					expectsContinuation = true;
					j++;
					continue;
				}
				if (s === "}") {
					if (brace === 0) break;
					brace--;
					expectsContinuation = false;
					j++;
					continue;
				}
				if (s === "<") {
					if (paren === 0 && brack === 0 && brace === 0) {
						angle++;
					}
					expectsContinuation = true;
					j++;
					continue;
				}
				if (s === ">" || s === ">>" || s === ">>>") {
					if (paren === 0 && brack === 0 && brace === 0) {
						if (angle === 0) break;
						angle = Math.max(0, angle - s.length);
					}
					expectsContinuation = false;
					j++;
					continue;
				}
				if (s === "|" || s === "&" || s === "=>" || s === "?" || s === ":" || s === "." || s === "..." || s === "-") {
					expectsContinuation = true;
					j++;
					continue;
				}
				expectsContinuation = false;
				j++;
				continue;
			}

			if (t.kind === "ident") {
				if (
					t.text === "extends" || t.text === "infer" || t.text === "keyof" ||
					t.text === "typeof" || t.text === "readonly" || t.text === "is" ||
					t.text === "asserts" || t.text === "unique" || t.text === "new" ||
					t.text === "in"
				) {
					expectsContinuation = true;
					j++;
					continue;
				}
			}
			expectsContinuation = false;
			j++;
		}
		return j;
	}

	/** Erase parameter types inside `( ... )` from `openParen` to `closeParen`. */
	function stripParamList(openParen: number, closeParen: number) {
		let j = openParen + 1;
		// Handle `this: SomeType` first parameter
		if (isK(j, "this") && isP(j + 1, ":")) {
			const typeEnd = scanTypeExpr(j + 2, new Set([",", ")"]));
			const eraseEnd = isP(typeEnd, ",") ? toks[typeEnd]!.end : toks[typeEnd - 1]!.end;
			erase(toks[j]!.start, eraseEnd);
			j = isP(typeEnd, ",") ? typeEnd + 1 : typeEnd;
		}
		let depth = 0;
		while (j < closeParen) {
			const t = toks[j]!;
			if (t.kind === "punct") {
				if (t.text === "(" || t.text === "[" || t.text === "{") { depth++; j++; continue; }
				if (t.text === ")" || t.text === "]" || t.text === "}") { if (depth > 0) depth--; j++; continue; }
			}
			if (depth === 0) {
				// Skip default value expression `= expr` until next `,` or `)` at depth 0
				if (isP(j, "=")) {
					j++;
					while (j < closeParen) {
						const dt = toks[j]!;
						if (dt.kind === "punct") {
							if (dt.text === "(" || dt.text === "[" || dt.text === "{") depth++;
							else if (dt.text === ")" || dt.text === "]" || dt.text === "}") {
								if (depth === 0) break;
								depth--;
							} else if (dt.text === "," && depth === 0) break;
						}
						j++;
					}
					continue;
				}
				// Parameter modifiers in constructors: public/private/protected/readonly/override
				if (t.kind === "ident" && CLASS_MODIFIERS.has(t.text) && j + 1 < closeParen && (toks[j + 1]!.kind === "ident" || isP(j + 1, "{") || isP(j + 1, "["))) {
					erase(t.start, t.end);
					j++;
					continue;
				}
				// Optional param `?` before `:` or `,` or `)` or `=`
				if (isP(j, "?") && (isP(j + 1, ":") || isP(j + 1, ",") || isP(j + 1, ")") || isP(j + 1, "="))) {
					erase(t.start, t.end);
					j++;
					continue;
				}
				// Type annotation `: Type`
				if (isP(j, ":")) {
					const endIdx = scanTypeExpr(j + 1, new Set([",", "=", ")"]));
					if (endIdx > j) {
						erase(t.start, toks[endIdx - 1]!.end);
						j = endIdx;
						continue;
					}
				}
			}
			j++;
		}
	}

	function isStmtStart(idx: number): boolean {
		if (idx === 0) return true;
		const prev = toks[idx - 1]!;
		if (prev.kind === "punct" && STMT_START_PUNCT.has(prev.text)) return true;
		if (toks[idx]!.lineBefore && prev.kind !== "punct") return true;
		if (toks[idx]!.lineBefore && prev.kind === "punct" && (prev.text === ")" || prev.text === "]" || prev.text === "}" || prev.text === "++")) return true;
		return false;
	}

	// Track brace scopes: "class" vs "block" vs "obj"
	const braceKinds: Array<"class" | "block" | "obj"> = [];
	const currentBrace = () => braceKinds[braceKinds.length - 1] ?? "block";

	let i = 0;
	while (i < n) {
		const t = toks[i]!;

		// Track closing braces
		if (isP(i, "}")) {
			braceKinds.pop();
			i++;
			continue;
		}

		// 1. `import` statements (type-only imports & inline `type` specifiers)
		if (isK(i, "import") && isStmtStart(i)) {
			// `import type ...`
			if (isK(i + 1, "type") && !isP(i + 2, "from") && !isK(i + 2, "from") && !isP(i + 2, ",")) {
				let j = i + 2;
				while (j < n && !isP(j, ";") && !(toks[j]!.lineBefore && j > i + 2 && toks[j - 1]!.kind === "str")) j++;
				const end = isP(j, ";") ? toks[j]!.end : toks[Math.min(j - 1, n - 1)]!.end;
				erase(t.start, end);
				i = isP(j, ";") ? j + 1 : j;
				continue;
			}
			// `import { type Foo, bar } from "..."`
			let openB = -1;
			if (isP(i + 1, "{")) openB = i + 1;
			else if (tok(i + 1)?.kind === "ident" && isP(i + 2, ",") && isP(i + 3, "{")) openB = i + 3;
			if (openB >= 0) {
				const closeB = findMatching(openB, "{", "}");
				if (closeB > openB) {
					let valueCount = 0;
					let typeCount = 0;
					let j = openB + 1;
					while (j < closeB) {
						if (isK(j, "type") && toks[j + 1]?.kind === "ident" && !isK(j + 1, "as")) {
							typeCount++;
							let specEnd = j + 2;
							if (isK(specEnd, "as") && specEnd + 1 < closeB) specEnd += 2;
							const eraseTo = isP(specEnd, ",") ? toks[specEnd]!.end : toks[specEnd - 1]!.end;
							erase(toks[j]!.start, eraseTo);
							j = isP(specEnd, ",") ? specEnd + 1 : specEnd;
							continue;
						}
						if (!isP(j, ",")) {
							valueCount++;
							while (j < closeB && !isP(j, ",")) j++;
						}
						if (isP(j, ",")) j++;
					}
					// If ALL named specifiers were `type` and there is no default import, erase whole import!
					if (typeCount > 0 && valueCount === 0 && openB === i + 1) {
						let k = closeB + 1;
						while (k < n && !isP(k, ";") && !(toks[k]!.lineBefore && toks[k - 1]!.kind === "str")) k++;
						const end = isP(k, ";") ? toks[k]!.end : toks[Math.min(k - 1, n - 1)]!.end;
						erase(t.start, end);
						i = isP(k, ";") ? k + 1 : k;
						continue;
					}
					i = closeB + 1;
					continue;
				}
			}
		}

		// 2. `export type ...` / `export interface ...` / `export declare ...` / `export { type A, B }`
		if (isK(i, "export") && isStmtStart(i)) {
			if (isK(i + 1, "type")) {
				if (isP(i + 2, "{")) {
					const closeB = findMatching(i + 2, "{", "}");
					let k = closeB >= 0 ? closeB + 1 : i + 3;
					if (isK(k, "from") && k + 1 < n) k += 2;
					if (isP(k, ";")) k++;
					erase(t.start, toks[Math.min(k - 1, n - 1)]!.end);
					i = k;
					continue;
				}
				if (isP(i + 2, "*")) {
					let k = i + 3;
					while (k < n && !isP(k, ";") && !(toks[k]!.lineBefore && toks[k - 1]!.kind === "str")) k++;
					if (isP(k, ";")) k++;
					erase(t.start, toks[Math.min(k - 1, n - 1)]!.end);
					i = k;
					continue;
				}
				// `export type Foo<T> = ...`
				if (tok(i + 2)?.kind === "ident") {
					let k = i + 3;
					if (isP(k, "<")) {
						const endA = findMatchingAngle(k);
						if (endA >= 0) k = endA + 1;
					}
					if (isP(k, "=")) {
						const endT = scanTypeExpr(k + 1, new Set([";"]), true);
						const finalIdx = isP(endT, ";") ? endT : endT - 1;
						erase(t.start, toks[Math.min(finalIdx, n - 1)]!.end);
						i = isP(endT, ";") ? endT + 1 : endT;
						continue;
					}
				}
			}
			if (isK(i + 1, "interface") && tok(i + 2)?.kind === "ident") {
				let k = i + 3;
				while (k < n && !isP(k, "{")) k++;
				const closeB = isP(k, "{") ? findMatching(k, "{", "}") : -1;
				if (closeB >= 0) {
					erase(t.start, toks[closeB]!.end);
					i = closeB + 1;
					continue;
				}
			}
			if (isK(i + 1, "declare")) {
				// Let declare handler below erase starting at `export`
				let k = i + 2;
				while (k < n && !isP(k, ";") && !isP(k, "{")) k++;
				if (isP(k, "{")) {
					const closeB = findMatching(k, "{", "}");
					if (closeB >= 0) {
						erase(t.start, toks[closeB]!.end);
						i = closeB + 1;
						continue;
					}
				} else if (k < n) {
					erase(t.start, toks[k]!.end);
					i = k + 1;
					continue;
				}
			}
			if (isP(i + 1, "{")) {
				const closeB = findMatching(i + 1, "{", "}");
				if (closeB > i + 1) {
					let valueCount = 0;
					let typeCount = 0;
					let j = i + 2;
					while (j < closeB) {
						if (isK(j, "type") && toks[j + 1]?.kind === "ident" && !isK(j + 1, "as")) {
							typeCount++;
							let specEnd = j + 2;
							if (isK(specEnd, "as") && specEnd + 1 < closeB) specEnd += 2;
							const eraseTo = isP(specEnd, ",") ? toks[specEnd]!.end : toks[specEnd - 1]!.end;
							erase(toks[j]!.start, eraseTo);
							j = isP(specEnd, ",") ? specEnd + 1 : specEnd;
							continue;
						}
						if (!isP(j, ",")) {
							valueCount++;
							while (j < closeB && !isP(j, ",")) j++;
						}
						if (isP(j, ",")) j++;
					}
					if (typeCount > 0 && valueCount === 0) {
						let k = closeB + 1;
						if (isK(k, "from") && k + 1 < n) k += 2;
						if (isP(k, ";")) k++;
						erase(t.start, toks[Math.min(k - 1, n - 1)]!.end);
						i = k;
						continue;
					}
					i = closeB + 1;
					continue;
				}
			}
		}

		// 3. Standalone `interface Foo { ... }`
		if (isK(i, "interface") && isStmtStart(i) && tok(i + 1)?.kind === "ident") {
			let k = i + 2;
			while (k < n && !isP(k, "{")) k++;
			const closeB = isP(k, "{") ? findMatching(k, "{", "}") : -1;
			if (closeB >= 0) {
				erase(t.start, toks[closeB]!.end);
				i = closeB + 1;
				continue;
			}
		}

		// 4. Standalone `type Foo<T> = ...`
		if (isK(i, "type") && isStmtStart(i) && tok(i + 1)?.kind === "ident") {
			let k = i + 2;
			if (isP(k, "<")) {
				const endA = findMatchingAngle(k);
				if (endA >= 0) k = endA + 1;
			}
			if (isP(k, "=")) {
				const endT = scanTypeExpr(k + 1, new Set([";"]), true);
				const finalIdx = isP(endT, ";") ? endT : endT - 1;
				erase(t.start, toks[Math.min(finalIdx, n - 1)]!.end);
				i = isP(endT, ";") ? endT + 1 : endT;
				continue;
			}
		}

		// 5. Standalone `declare ...`
		if (isK(i, "declare") && isStmtStart(i) && tok(i + 1)?.kind === "ident" && !isP(i + 1, "(") && !isP(i + 1, "=")) {
			let k = i + 1;
			while (k < n && !isP(k, ";") && !isP(k, "{")) k++;
			if (isP(k, "{")) {
				const closeB = findMatching(k, "{", "}");
				if (closeB >= 0) {
					erase(t.start, toks[closeB]!.end);
					i = closeB + 1;
					continue;
				}
			} else if (k < n) {
				erase(t.start, toks[k]!.end);
				i = k + 1;
				continue;
			}
		}

		// 6. `abstract class` / `class Foo<T> extends Bar<U> implements A, B {`
		if (isK(i, "abstract") && isK(i + 1, "class")) {
			erase(t.start, t.end);
			i++;
			continue;
		}
		if (isK(i, "class")) {
			let k = i + 1;
			if (tok(k)?.kind === "ident" && !isK(k, "extends") && !isK(k, "implements")) k++;
			if (isP(k, "<")) {
				const endA = findMatchingAngle(k);
				if (endA >= 0) {
					erase(toks[k]!.start, toks[endA]!.end);
					k = endA + 1;
				}
			}
			if (isK(k, "extends")) {
				k++;
				// Scan base expression until `{` or `implements` (erasing `<...>` type args on base / calls)
				let pDepth = 0;
				while (k < n && !(pDepth === 0 && (isP(k, "{") || isK(k, "implements")))) {
					if (isP(k, "(")) { pDepth++; k++; continue; }
					if (isP(k, ")")) { if (pDepth > 0) pDepth--; k++; continue; }
					if (isP(k, "<")) {
						const endA = findMatchingAngle(k);
						if (endA >= 0 && (isP(endA + 1, "{") || isK(endA + 1, "implements") || isP(endA + 1, "("))) {
							erase(toks[k]!.start, toks[endA]!.end);
							k = endA + 1;
							continue;
						}
					}
					k++;
				}
			}
			if (isK(k, "implements")) {
				const implStart = toks[k]!.start;
				while (k < n && !isP(k, "{")) k++;
				if (k > i) erase(implStart, toks[k - 1]!.end);
			}
			if (isP(k, "{")) {
				braceKinds.push("class");
				i = k + 1;
				continue;
			}
		}

		// 7. Class member handling (when directly inside a class body)
		if (currentBrace() === "class") {
			// Method or field inside class: `(public|private|...|override)* (static|async|get|set)* name<T>(params): Ret {`
			if ((t.kind === "ident" || isP(i, "[")) && isStmtStart(i)) {
				let k = i;
				while (k < n && toks[k]!.kind === "ident" && CLASS_MODIFIERS.has(toks[k]!.text) && tok(k + 1) && !isP(k + 1, "(") && !isP(k + 1, ":") && !isP(k + 1, "=")) {
					if (toks[k]!.text === "declare" || toks[k]!.text === "abstract") {
						let dk = k + 1;
						while (dk < n && !isP(dk, ";") && !isP(dk, "{") && !(toks[dk]!.lineBefore && dk > k + 1 && !isP(dk - 1, ":"))) dk++;
						if (isP(dk, ";")) {
							erase(t.start, toks[dk]!.end);
							i = dk + 1;
							k = -1;
							break;
						}
					}
					erase(toks[k]!.start, toks[k]!.end);
					k++;
				}
				if (k < 0) continue;
				while (isK(k, "static") || isK(k, "async") || isK(k, "get") || isK(k, "set")) {
					if (tok(k + 1) && !isP(k + 1, "(") && !isP(k + 1, ":") && !isP(k + 1, "=")) k++;
					else break;
				}
				if (isP(k, "*")) k++;
				if (isP(k, "[")) {
					const cb = findMatching(k, "[", "]");
					if (cb >= 0) k = cb + 1;
				} else if (tok(k)?.kind === "ident") {
					k++;
				}
				// Optional `?` or definite assignment `!`
				if ((isP(k, "?") || isP(k, "!")) && (isP(k + 1, ":") || isP(k + 1, "=") || isP(k + 1, ";") || isP(k + 1, "("))) {
					erase(toks[k]!.start, toks[k]!.end);
					k++;
				}
				// Field `: Type`
				if (isP(k, ":")) {
					const endT = scanTypeExpr(k + 1, new Set(["=", ";", "}"]), true);
					if (endT > k) {
						erase(toks[k]!.start, toks[endT - 1]!.end);
						i = endT;
						continue;
					}
				}
				// Method `<T>(params): ReturnType {` or overload `;`
				let angleStart = -1;
				if (isP(k, "<")) {
					const endA = findMatchingAngle(k);
					if (endA >= 0 && isP(endA + 1, "(")) {
						angleStart = k;
						erase(toks[k]!.start, toks[endA]!.end);
						k = endA + 1;
					}
				}
				if (isP(k, "(")) {
					const closeP = findMatching(k, "(", ")");
					if (closeP >= 0) {
						let afterP = closeP + 1;
						let retEnd = afterP;
						if (isP(afterP, ":")) {
							retEnd = scanTypeExpr(afterP + 1, new Set(["{", ";"]));
						}
						if (isP(retEnd, "{")) {
							stripParamList(k, closeP);
							if (isP(afterP, ":")) erase(toks[afterP]!.start, toks[retEnd - 1]!.end);
							braceKinds.push("block");
							i = retEnd + 1;
							continue;
						}
						// Method overload signature without body (ends in `;`)
						if (isP(retEnd, ";") && (angleStart >= 0 || isP(afterP, ":"))) {
							erase(t.start, toks[retEnd]!.end);
							i = retEnd + 1;
							continue;
						}
					}
				}
			}
		}

		// 8. `function name?<T>(params): ReturnType { ... }` (and overload signatures `;`)
		if (isK(i, "function")) {
			const fnStart = isK(i - 1, "async") ? toks[i - 1]!.start : t.start;
			let k = i + 1;
			if (isP(k, "*")) k++;
			if (tok(k)?.kind === "ident") k++;
			if (isP(k, "<")) {
				const endA = findMatchingAngle(k);
				if (endA >= 0) {
					erase(toks[k]!.start, toks[endA]!.end);
					k = endA + 1;
				}
			}
			if (isP(k, "(")) {
				const closeP = findMatching(k, "(", ")");
				if (closeP >= 0) {
					let afterP = closeP + 1;
					let retEnd = afterP;
					if (isP(afterP, ":")) {
						retEnd = scanTypeExpr(afterP + 1, new Set(["{", ";"]));
					}
					if (isP(retEnd, ";")) {
						// Overload signature — erase whole line (including leading `export` if any)
						const startPos = isK(i - 1, "export") ? toks[i - 1]!.start : fnStart;
						erase(startPos, toks[retEnd]!.end);
						i = retEnd + 1;
						continue;
					}
					stripParamList(k, closeP);
					if (isP(afterP, ":")) {
						erase(toks[afterP]!.start, toks[retEnd - 1]!.end);
					}
					if (isP(retEnd, "{")) {
						braceKinds.push("block");
						i = retEnd + 1;
						continue;
					}
					i = retEnd;
					continue;
				}
			}
		}

		// 9. Variable declarations: `const|let|var name!: Type = ...` / `const { a }: Type = ...`
		if ((isK(i, "const") || isK(i, "let") || isK(i, "var")) && (i === 0 || !isP(i - 1, "."))) {
			let k = i + 1;
			// Handle one or more declarators separated by `,` (at top level of declaration)
			if (tok(k)?.kind === "ident") {
				k++;
			} else if (isP(k, "{")) {
				const cb = findMatching(k, "{", "}");
				if (cb >= 0) k = cb + 1;
			} else if (isP(k, "[")) {
				const cb = findMatching(k, "[", "]");
				if (cb >= 0) k = cb + 1;
			}
			if (isP(k, "!") && isP(k + 1, ":")) {
				erase(toks[k]!.start, toks[k]!.end);
				k++;
			}
			if (isP(k, ":")) {
				const endT = scanTypeExpr(k + 1, new Set(["=", ";", ",", ")"]), true);
				if (endT > k) {
					erase(toks[k]!.start, toks[endT - 1]!.end);
					i = endT;
					continue;
				}
			}
		}

		// 10. Generic arrow function `<T>(a: A): R =>`
		if (isP(i, "<")) {
			const prev = i > 0 ? toks[i - 1] : undefined;
			const canBeGenericArrow = !prev || (prev.kind === "punct" && (
				prev.text === "=" || prev.text === "(" || prev.text === "," || prev.text === "[" ||
				prev.text === ":" || prev.text === "=>" || prev.text === "?" || prev.text === ";" || prev.text === "{"
			)) || (prev.kind === "ident" && (prev.text === "return" || prev.text === "async" || prev.text === "export" || prev.text === "default"));
			if (canBeGenericArrow) {
				const endA = findMatchingAngle(i);
				if (endA >= 0 && isP(endA + 1, "(")) {
					const closeP = findMatching(endA + 1, "(", ")");
					if (closeP >= 0) {
						let afterP = closeP + 1;
						let retEnd = afterP;
						if (isP(afterP, ":")) {
							retEnd = scanTypeExpr(afterP + 1, new Set(["=>"]));
						}
						if (isP(retEnd, "=>")) {
							erase(t.start, toks[endA]!.end);
							stripParamList(endA + 1, closeP);
							if (isP(afterP, ":")) eraseFlat(toks[closeP]!.end, toks[retEnd]!.start);
							i = retEnd + 1;
							continue;
						}
					}
				}
			}
			// Generic call expression: `foo<T, U>(...)` or `new Map<K, V>(...)` or ``tag<T>`...` ``
			if (prev && (prev.kind === "ident" || (prev.kind === "punct" && (prev.text === ")" || prev.text === "]")))) {
				if (!REGEX_AFTER_KW.has(prev.text) || prev.text === "new") {
					const endA = findMatchingAngle(i);
					if (endA >= 0 && (isP(endA + 1, "(") || toks[endA + 1]?.kind === "tpl")) {
						erase(t.start, toks[endA]!.end);
						i = endA + 1;
						continue;
					}
				}
			}
		}

		// 11. Arrow function `(a: A, b?: B): R =>`
		if (isP(i, "(")) {
			const closeP = findMatching(i, "(", ")");
			if (closeP >= 0) {
				let afterP = closeP + 1;
				if (isP(afterP, "=>")) {
					stripParamList(i, closeP);
				} else if (isP(afterP, ":")) {
					const retEnd = scanTypeExpr(afterP + 1, new Set(["=>", "{", ";", ",", ")"]));
					if (isP(retEnd, "=>")) {
						stripParamList(i, closeP);
						eraseFlat(toks[closeP]!.end, toks[retEnd]!.start);
					}
				}
			}
		}

		// 12. Object method shorthand `foo<T>(a: A): R {`
		if (currentBrace() === "obj" && t.kind === "ident" && (isP(i + 1, "(") || isP(i + 1, "<"))) {
			let k = i + 1;
			if (isP(k, "<")) {
				const endA = findMatchingAngle(k);
				if (endA >= 0 && isP(endA + 1, "(")) {
					erase(toks[k]!.start, toks[endA]!.end);
					k = endA + 1;
				}
			}
			if (isP(k, "(")) {
				const closeP = findMatching(k, "(", ")");
				if (closeP >= 0) {
					const afterP = closeP + 1;
					const retEnd = isP(afterP, ":") ? scanTypeExpr(afterP + 1, new Set(["{", ",", "}"])) : afterP;
					if (isP(retEnd, "{")) {
						stripParamList(k, closeP);
						if (isP(afterP, ":")) erase(toks[afterP]!.start, toks[retEnd - 1]!.end);
						braceKinds.push("block");
						i = retEnd + 1;
						continue;
					}
				}
			}
		}

		// 13. `as Type` / `satisfies Type`
		if ((isK(i, "as") || isK(i, "satisfies")) && i > 0) {
			const prev = toks[i - 1]!;
			const validLhs = prev.kind === "ident" || prev.kind === "num" || prev.kind === "str" ||
				prev.kind === "tpl" || prev.kind === "regex" ||
				(prev.kind === "punct" && (prev.text === ")" || prev.text === "]" || prev.text === "}"));
			// Don't touch `import * as ns` or `as` when it's a property name `.as` or object key `as:`
			if (validLhs && !isP(i - 1, ".") && !isP(i + 1, ":") && prev.text !== "*") {
				const endT = scanTypeExpr(i + 1, new Set([",", ";", ")", "]", "}", "=", "&&", "||", "??", "?", ":", "+", "-", "*", "/", "==", "===", "!=", "!=="]), true);
				if (endT > i + 1) {
					erase(t.start, toks[endT - 1]!.end);
					i = endT;
					continue;
				}
			}
		}

		// 14. Postfix non-null assertion `x!`
		if (isP(i, "!") && i > 0) {
			const prev = toks[i - 1]!;
			const next = toks[i + 1];
			const isPostfix = !t.lineBefore && (
				(prev.kind === "ident" && !REGEX_AFTER_KW.has(prev.text)) ||
				(prev.kind === "punct" && (prev.text === ")" || prev.text === "]"))
			);
			const nextNotExprStart = !next || (next.kind === "punct" && (
				next.text === "." || next.text === "[" || next.text === "(" || next.text === "," ||
				next.text === ";" || next.text === ")" || next.text === "]" || next.text === "}" ||
				next.text === "?" || next.text === ":" || next.text === "&&" || next.text === "||" ||
				next.text === "??" || next.text === "==" || next.text === "===" || next.text === "!=" ||
				next.text === "!==" || next.text === "+" || next.text === "-" || next.text === "*" ||
				next.text === "/" || next.text === "%" || next.text === "**" || next.text === "|" ||
				next.text === "&" || next.text === "^" || next.text === "<<" || next.text === ">>" ||
				next.text === ">>>" || next.text === "<" || next.text === ">" || next.text === "<=" ||
				next.text === ">=" || next.text === "="
			)) || next.lineBefore;
			if (isPostfix && nextNotExprStart) {
				erase(t.start, t.end);
				i++;
				continue;
			}
		}

		// Track `{` for block vs object literal
		if (isP(i, "{")) {
			const prev = i > 0 ? toks[i - 1] : undefined;
			const isObj = !!prev && (
				(prev.kind === "punct" && (prev.text === "=" || prev.text === "(" || prev.text === "," || prev.text === "[" || prev.text === ":" || prev.text === "?")) ||
				(prev.kind === "ident" && prev.text === "return")
			);
			braceKinds.push(isObj ? "obj" : "block");
		}

		i++;
	}

	return out.join("");
}
