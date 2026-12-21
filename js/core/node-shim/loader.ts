// SPDX-License-Identifier: MIT
// Copyright (C) 2026 rekernel contributors
// WebContainers-style CJS require() + ESM (import/export/import.meta/top-level
// await) module loader resolving directly from the real guest Linux filesystem
// (node_modules, package.json main/type/exports conditional resolution, builtins,
// circular-import safety, and zero-dependency character-level ESM transform).

import { AT_FDCWD } from "../js-protocol.ts";
import { hasStaticEsmSyntax, transformEsmSource } from "./esm-transform.ts";
import { stripTypeScriptTypes } from "./ts-strip.ts";
import type { SyscallClient } from "./syscall.ts";

const utf8Dec = new TextDecoder();

export interface ModuleLoaderContext {
	sys: SyscallClient;
	pathMod: {
		resolve: (...p: string[]) => string;
		dirname: (p: string) => string;
		basename: (p: string) => string;
		extname: (p: string) => string;
		join: (...p: string[]) => string;
		isAbsolute: (p: string) => boolean;
	};
	builtins: Record<string, unknown>;
	getCwd: () => string;
	globalEnv: Record<string, unknown>;
}

interface CjsModule {
	id: string;
	filename: string;
	exports: any;
	loaded: boolean;
	parent: CjsModule | null;
	children: CjsModule[];
	paths: string[];
}

const AsyncFunction = Object.getPrototypeOf(async function () {}).constructor as new (...args: string[]) => (...a: unknown[]) => Promise<unknown>;

function stripShebang(src: string): string {
	return src.startsWith("#!") ? src.replace(/^#![^\r\n]*/, "") : src;
}

function esmDefault(mod: Record<string, unknown>): unknown {
	return mod && typeof mod === "object" && "default" in mod ? mod.default : mod;
}

function esmStar(dst: Record<string, unknown>, src: Record<string, unknown>): void {
	if (!src || typeof src !== "object") return;
	for (const key of Object.keys(src)) {
		if (key === "default" || key in dst) continue;
		Object.defineProperty(dst, key, {
			enumerable: true,
			configurable: true,
			get() { return src[key]; },
		});
	}
}

function esmReexport(dst: Record<string, unknown>, src: Record<string, unknown>, pairs: Array<[string, string]>): void {
	for (const [orig, exported] of pairs) {
		Object.defineProperty(dst, exported, {
			enumerable: true,
			configurable: true,
			get() { return orig === "default" ? esmDefault(src) : src[orig]; },
		});
	}
}

export function createModuleLoader(ctx: ModuleLoaderContext) {
	const { sys, pathMod, builtins, getCwd } = ctx;
	const cjsCache: Record<string, CjsModule> = Object.create(null);
	const esmExportsCache = new Map<string, Record<string, unknown>>();
	const esmPromises = new Map<string, Promise<Record<string, unknown>>>();
	const activeEsmStack = new Set<string>();
	const statCache = new Map<string, number>(); // path -> file type mode (0 = missing)

	function fileMode(p: string): number {
		const cached = statCache.get(p);
		if (cached !== undefined) return cached;
		const r = sys.statat(AT_FDCWD, p, 0);
		const m = r.err === 0 && r.stat ? (r.stat.mode & 0o170000) : 0;
		statCache.set(p, m);
		return m;
	}

	function isFile(p: string): boolean { return fileMode(p) === 0o100000; }
	function isDir(p: string): boolean { return fileMode(p) === 0o040000; }

	function readText(p: string): string {
		const r = sys.readFile(p, 0);
		if (r.err) throw new Error(`Cannot read file '${p}' (errno ${r.err})`);
		return utf8Dec.decode(r.data);
	}

	const pkgCache = new Map<string, Record<string, any> | null>();
	function readPkgJson(dir: string): Record<string, any> | null {
		if (pkgCache.has(dir)) return pkgCache.get(dir)!;
		const p = pathMod.join(dir, "package.json");
		let res: Record<string, any> | null = null;
		if (isFile(p)) {
			try { res = JSON.parse(readText(p)) as Record<string, any>; } catch { res = null; }
		}
		pkgCache.set(dir, res);
		return res;
	}

	function nearestPkgType(filePath: string): "module" | "commonjs" {
		let dir = pathMod.dirname(filePath);
		for (;;) {
			const pkg = readPkgJson(dir);
			if (pkg && (pkg.type === "module" || pkg.type === "commonjs")) return pkg.type;
			const parent = pathMod.dirname(dir);
			if (parent === dir) return "commonjs";
			dir = parent;
		}
	}

	function resolveConditionTarget(entry: unknown, conditions: string[]): string | null {
		if (typeof entry === "string") return entry;
		if (Array.isArray(entry)) {
			for (const item of entry) {
				const found = resolveConditionTarget(item, conditions);
				if (found) return found;
			}
			return null;
		}
		if (entry && typeof entry === "object") {
			for (const [k, v] of Object.entries(entry as Record<string, unknown>)) {
				if (conditions.includes(k)) {
					const found = resolveConditionTarget(v, conditions);
					if (found) return found;
				}
			}
		}
		return null;
	}

	function resolvePackageExports(pkgDir: string, pkg: Record<string, any>, subpath: string, conditions: string[]): string | null {
		const exportsField = pkg.exports;
		if (!exportsField) return null;
		const key = subpath ? `./${subpath}` : ".";
		if (typeof exportsField === "string") {
			return key === "." ? pathMod.resolve(pkgDir, exportsField) : null;
		}
		if (typeof exportsField === "object" && !Array.isArray(exportsField)) {
			const keys = Object.keys(exportsField);
			const isSubpathMap = keys.some((k) => k.startsWith("."));
			if (!isSubpathMap) {
				if (key !== ".") return null;
				const target = resolveConditionTarget(exportsField, conditions);
				return target ? pathMod.resolve(pkgDir, target) : null;
			}
			if (key in exportsField) {
				const target = resolveConditionTarget(exportsField[key], conditions);
				return target ? pathMod.resolve(pkgDir, target) : null;
			}
			for (const [pat, val] of Object.entries(exportsField)) {
				const star = pat.indexOf("*");
				if (star < 0) continue;
				const pre = pat.slice(0, star), suf = pat.slice(star + 1);
				if (key.startsWith(pre) && key.endsWith(suf) && key.length >= pre.length + suf.length) {
					const matched = key.slice(pre.length, key.length - suf.length);
					const target = resolveConditionTarget(val, conditions);
					if (target) return pathMod.resolve(pkgDir, target.replace("*", matched));
				}
			}
		}
		return null;
	}

	function isTsPath(p: string): boolean {
		return p.endsWith(".ts") || p.endsWith(".mts") || p.endsWith(".cts");
	}

	function resolvePackageImports(fromDir: string, specifier: string, conditions: string[]): string | null {
		let cur = fromDir;
		for (;;) {
			const pkg = readPkgJson(cur);
			if (pkg) {
				const importsField = pkg.imports;
				if (importsField && typeof importsField === "object") {
					let target: string | null = null;
					if (specifier in importsField) {
						target = resolveConditionTarget(importsField[specifier], conditions);
					} else {
						for (const [pat, val] of Object.entries(importsField)) {
							const star = pat.indexOf("*");
							if (star < 0) continue;
							const pre = pat.slice(0, star), suf = pat.slice(star + 1);
							if (specifier.startsWith(pre) && specifier.endsWith(suf) && specifier.length >= pre.length + suf.length) {
								const matched = specifier.slice(pre.length, specifier.length - suf.length);
								const resolved = resolveConditionTarget(val, conditions);
								if (resolved) { target = resolved.replace("*", matched); break; }
							}
						}
					}
					if (target) {
						if (target.startsWith("./") || target.startsWith("../") || target.startsWith("/")) {
							const full = pathMod.resolve(cur, target);
							return tryFile(full) ?? tryDir(full, conditions);
						}
						return resolveFile(target, cur, conditions);
					}
				}
				return null;
			}
			const parent = pathMod.dirname(cur);
			if (parent === cur) return null;
			cur = parent;
		}
	}

	function tryFile(base: string): string | null {
		if (isFile(base)) return base;
		for (const ext of [".js", ".cjs", ".mjs", ".ts", ".mts", ".cts", ".json"]) {
			if (isFile(base + ext)) return base + ext;
		}
		return null;
	}

	function tryDir(dir: string, conditions: string[]): string | null {
		if (!isDir(dir)) return null;
		const pkg = readPkgJson(dir);
		if (pkg) {
			const exp = resolvePackageExports(dir, pkg, "", conditions);
			if (exp && isFile(exp)) return exp;
			if (typeof pkg.main === "string") {
				const mainPath = pathMod.resolve(dir, pkg.main);
				const found = tryFile(mainPath) ?? (isDir(mainPath) ? tryFile(pathMod.join(mainPath, "index")) : null);
				if (found) return found;
			}
		}
		return tryFile(pathMod.join(dir, "index"));
	}

	function resolveFile(specifier: string, fromDir: string, conditions: string[]): string {
		const bare = specifier.startsWith("node:") ? specifier.slice(5) : specifier;
		if (bare in builtins) return `node:${bare}`;
		if (bare.endsWith("/package.json") && bare.slice(0, -13) in builtins) {
			return `node-pkg:${bare.slice(0, -13)}`;
		}

		if (specifier.startsWith("file://")) {
			const p = decodeURIComponent(new URL(specifier).pathname);
			const f = tryFile(p) ?? tryDir(p, conditions);
			if (f) return f;
		}

		if (specifier.startsWith("#")) {
			const found = resolvePackageImports(fromDir, specifier, conditions);
			if (found) return found;
			const err = new Error(`Cannot find package import '${specifier}' from '${fromDir}'`) as Error & { code: string };
			err.code = "ERR_PACKAGE_IMPORT_NOT_DEFINED";
			throw err;
		}

		if (specifier.startsWith("./") || specifier.startsWith("../") || specifier === "." || specifier === ".." || specifier.startsWith("/")) {
			const full = pathMod.resolve(fromDir, specifier);
			const found = tryFile(full) ?? tryDir(full, conditions);
			if (found) return found;
			if (/(?:^|\/)(?:@lydell\/)?node-pty(?:-[^/]+)?(?:\/|$)/.test(full) && "node-pty" in builtins) {
				return "node:node-pty";
			}
			const err = new Error(`Cannot find module '${specifier}' from '${fromDir}'`) as Error & { code: string };
			err.code = "MODULE_NOT_FOUND";
			throw err;
		}

		let pkgName: string;
		let subpath = "";
		if (specifier.startsWith("@")) {
			const parts = specifier.split("/");
			pkgName = parts.slice(0, 2).join("/");
			subpath = parts.slice(2).join("/");
		} else {
			const slash = specifier.indexOf("/");
			pkgName = slash >= 0 ? specifier.slice(0, slash) : specifier;
			subpath = slash >= 0 ? specifier.slice(slash + 1) : "";
		}

		let cur = fromDir;
		for (;;) {
			const pkgDir = pathMod.join(cur, "node_modules", pkgName);
			if (isDir(pkgDir)) {
				const pkg = readPkgJson(pkgDir);
				if (pkg && pkg.exports) {
					const exp = resolvePackageExports(pkgDir, pkg, subpath, conditions);
					if (exp) {
						const found = tryFile(exp) ?? tryDir(exp, conditions);
						if (found) return found;
					}
				}
				const target = subpath ? pathMod.join(pkgDir, subpath) : pkgDir;
				const found = tryFile(target) ?? tryDir(target, conditions);
				if (found) return found;
			}
			const parent = pathMod.dirname(cur);
			if (parent === cur) break;
			cur = parent;
		}

		const err = new Error(`Cannot find package '${specifier}' imported from '${fromDir}'`) as Error & { code: string };
		err.code = "MODULE_NOT_FOUND";
		throw err;
	}

	function makeRequire(fromDir: string, parent: CjsModule | null = null) {
		const req = ((specifier: string) => loadCjs(specifier, fromDir, parent)) as ((id: string) => any) & {
			resolve: ((id: string) => string) & { paths: (id: string) => string[] };
			cache: Record<string, CjsModule>;
			main: CjsModule | undefined;
		};
		const resolveFn = ((id: string) => resolveFile(id, fromDir, ["node", "require", "default"])) as typeof req.resolve;
		resolveFn.paths = () => [pathMod.join(fromDir, "node_modules")];
		req.resolve = resolveFn;
		req.cache = cjsCache;
		req.main = undefined;
		return req;
	}

	function loadCjs(specifier: string, fromDir: string, parent: CjsModule | null = null): any {
		const resolved = resolveFile(specifier, fromDir, ["node", "require", "default"]);
		if (resolved.startsWith("node:")) {
			return builtins[resolved.slice(5)];
		}
		if (resolved.startsWith("node-pkg:")) {
			return { name: resolved.slice(9), version: "1.0.0" };
		}
		const cached = cjsCache[resolved];
		if (cached) return cached.exports;

		const mod: CjsModule = {
			id: resolved,
			filename: resolved,
			exports: {},
			loaded: false,
			parent,
			children: [],
			paths: [],
		};
		if (parent) parent.children.push(mod);
		cjsCache[resolved] = mod;

		try {
			const rawSrc = readText(resolved);
			if (resolved.endsWith(".json")) {
				mod.exports = JSON.parse(rawSrc);
				mod.loaded = true;
				return mod.exports;
			}
			const src = isTsPath(resolved) ? stripTypeScriptTypes(rawSrc) : rawSrc;
			const dir = pathMod.dirname(resolved);
			const localRequire = makeRequire(dir, mod);
			const body = stripShebang(src) + `\n//# sourceURL=${resolved}`;
			const wrapper = new Function(
				"exports", "require", "module", "__filename", "__dirname",
				body,
			);
			wrapper(mod.exports, localRequire, mod, resolved, dir);
			mod.loaded = true;
			return mod.exports;
		} catch (e) {
			delete cjsCache[resolved];
			throw e;
		}
	}

	function loadEsm(specifier: string, fromDir: string, isEntry = false): Promise<Record<string, unknown>> {
		const resolved = resolveFile(specifier, fromDir, ["node", "import", "default"]);
		if (resolved.startsWith("node:")) {
			const b = builtins[resolved.slice(5)] as Record<string, unknown>;
			return Promise.resolve(b && (typeof b === "object" || typeof b === "function") ? { default: b, ...b } : { default: b });
		}
		// Circular import cycle guard: return live exports object immediately instead of deadlocking!
		if (activeEsmStack.has(resolved)) {
			return Promise.resolve(esmExportsCache.get(resolved)!);
		}
		const existing = esmPromises.get(resolved);
		if (existing) return existing;

		const exportsObj: Record<string, unknown> = Object.create(null);
		Object.defineProperty(exportsObj, Symbol.toStringTag, { value: "Module" });
		esmExportsCache.set(resolved, exportsObj);

		const promise = (async () => {
			if (resolved.endsWith(".json")) {
				exportsObj.default = JSON.parse(readText(resolved));
				return exportsObj;
			}
			const rawSrc = readText(resolved);
			const src = isTsPath(resolved) ? stripTypeScriptTypes(rawSrc) : rawSrc;
			const isEsm = resolved.endsWith(".mjs") || resolved.endsWith(".mts") || (!resolved.endsWith(".cjs") && !resolved.endsWith(".cts") && (nearestPkgType(resolved) === "module" || hasStaticEsmSyntax(src)));
			if (!isEsm) {
				const cjsExp = loadCjs(resolved, pathMod.dirname(resolved), null);
				exportsObj.default = cjsExp;
				if (cjsExp && typeof cjsExp === "object") {
					for (const [k, v] of Object.entries(cjsExp as Record<string, unknown>)) {
						if (k !== "default") exportsObj[k] = v;
					}
				}
				return exportsObj;
			}

			activeEsmStack.add(resolved);
			try {
				const dir = pathMod.dirname(resolved);
				const importMeta = {
					url: `file://${resolved}`,
					filename: resolved,
					dirname: dir,
					main: isEntry,
					resolve: (spec: string) => {
						const r = resolveFile(spec, dir, ["node", "import", "default"]);
						return r.startsWith("node:") ? r : `file://${r}`;
					},
				};
				const esmImport = (spec: string) => loadEsm(spec, dir, false);
				const transformed = transformEsmSource(src) + `\n//# sourceURL=${resolved}`;
				const fn = new AsyncFunction(
					"__esm_import__", "__dynamic_import__", "__esm_exports__", "__import_meta__",
					"__esm_def__", "__esm_star__", "__esm_reexport__",
					transformed,
				);
				await fn(
					esmImport, esmImport, exportsObj, importMeta,
					esmDefault, esmStar, esmReexport,
				);
				return exportsObj;
			} finally {
				activeEsmStack.delete(resolved);
			}
		})();

		esmPromises.set(resolved, promise);
		promise.catch(() => {
			esmPromises.delete(resolved);
			esmExportsCache.delete(resolved);
		});
		return promise;
	}

	async function runInlineCode(code: string, opts: { isModule?: boolean; print?: boolean; cwd?: string } = {}): Promise<void> {
		const dir = opts.cwd ?? getCwd();
		const useEsm = opts.isModule || hasStaticEsmSyntax(code);
		const g = ctx.globalEnv;
		if (useEsm) {
			const exportsObj: Record<string, unknown> = Object.create(null);
			const importMeta = { url: `file://${dir}/[eval]`, filename: `${dir}/[eval]`, dirname: dir, main: true };
			const esmImport = (spec: string) => loadEsm(spec, dir, false);
			const transformed = transformEsmSource(code);
			const fn = new AsyncFunction(
				"__esm_import__", "__dynamic_import__", "__esm_exports__", "__import_meta__",
				"__esm_def__", "__esm_star__", "__esm_reexport__",
				transformed,
			);
			await fn(
				esmImport, esmImport, exportsObj, importMeta,
				esmDefault, esmStar, esmReexport,
			);
			return;
		}
		const req = makeRequire(dir, null);
		const body = opts.print ? `return (\n${code}\n);` : code;
		const fn = new Function("require", "__filename", "__dirname", body);
		const res = fn(req, `${dir}/[eval]`, dir);
		if (opts.print) (g.console as { log: (v: unknown) => void }).log(res);
	}

	async function runEntryFile(entryPath: string): Promise<void> {
		const abs = pathMod.resolve(getCwd(), entryPath);
		const rawSrc = readText(abs);
		const src = isTsPath(abs) ? stripTypeScriptTypes(rawSrc) : rawSrc;
		const isEsm = abs.endsWith(".mjs") || abs.endsWith(".mts") || (!abs.endsWith(".cjs") && !abs.endsWith(".cts") && (nearestPkgType(abs) === "module" || hasStaticEsmSyntax(src)));
		if (isEsm) {
			await loadEsm(abs, pathMod.dirname(abs), true);
		} else {
			loadCjs(abs, pathMod.dirname(abs), null);
		}
	}

	const moduleBuiltin = {
		builtinModules: Object.keys(builtins),
		isBuiltin: (name: string) => {
			const bare = name.startsWith("node:") ? name.slice(5) : name;
			return bare in builtins;
		},
		stripTypeScriptTypes,
		createRequire: (filename: string | URL) => {
			let p: string;
			if (filename instanceof URL) p = decodeURIComponent(filename.pathname);
			else if (typeof filename === "string" && filename.startsWith("file://")) p = decodeURIComponent(new URL(filename).pathname);
			else p = filename;
			return makeRequire(pathMod.dirname(p), null);
		},
		registerHooks: () => ({ deregister: () => {} }),
		enableCompileCache: () => ({ status: 0 }),
		Module: {
			builtinModules: Object.keys(builtins),
			createRequire: (filename: string | URL) => {
				let p: string;
				if (filename instanceof URL) p = decodeURIComponent(filename.pathname);
				else if (typeof filename === "string" && filename.startsWith("file://")) p = decodeURIComponent(new URL(filename).pathname);
				else p = filename;
				return makeRequire(pathMod.dirname(p), null);
			},
			_resolveFilename: (spec: string, parent?: { filename?: string }) =>
				resolveFile(spec, parent?.filename ? pathMod.dirname(parent.filename) : getCwd(), ["node", "require", "default"]),
		},
		default: undefined as unknown,
	};
	moduleBuiltin.default = moduleBuiltin;
	builtins.module = moduleBuiltin;

	return { loadCjs, loadEsm, makeRequire, resolveFile, runEntryFile, runInlineCode, moduleBuiltin };
}
