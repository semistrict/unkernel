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
	loop?: { beginAsync(): void; endAsync(): void };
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

const NativeFunction = Function;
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
	const { sys, pathMod, builtins, getCwd, loop } = ctx;
	const cjsCache: Record<string, CjsModule> = Object.create(null);
	const esmExportsCache = new Map<string, Record<string, unknown>>();
	const esmPromises = new Map<string, Promise<Record<string, unknown>>>();
	const inflightDeps = new Map<string, Set<string>>();
	const statCache = new Map<string, number>(); // path -> file type mode (0 = missing)

	function hasDependencyCycle(fromKey: string, targetKey: string): boolean {
		if (fromKey === targetKey) return true;
		const visited = new Set<string>([targetKey]);
		const queue = [targetKey];
		while (queue.length > 0) {
			const cur = queue.shift()!;
			const deps = inflightDeps.get(cur);
			if (!deps) continue;
			for (const next of deps) {
				if (next === fromKey) return true;
				if (!visited.has(next)) {
					visited.add(next);
					queue.push(next);
				}
			}
		}
		return false;
	}

	function fileMode(p: string): number {
		const cached = statCache.get(p);
		if (cached !== undefined) return cached;
		const r = sys.statat(AT_FDCWD, p, 0);
		const m = r.err === 0 && r.stat ? (r.stat.mode & 0o170000) : 0;
		// Never cache negative lookups (m === 0): dev servers / bundlers / tests frequently
		// create temp modules (e.g. vite.config.ts.timestamp-*.mjs) and import them right away.
		if (m !== 0) statCache.set(p, m);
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
			// Node.js package-scope rule: the nearest package.json always decides
			// the scope — missing "type" means "commonjs", never keep walking up
			// into a parent package (which would misclassify CJS deps under an ESM app).
			if (pkg) return pkg.type === "module" ? "module" : "commonjs";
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

	function splitQueryHash(specifier: string): { clean: string; suffix: string } {
		if (specifier.startsWith("data:") || specifier.startsWith("node:")) {
			return { clean: specifier, suffix: "" };
		}
		const q = specifier.indexOf("?");
		const h = specifier.indexOf("#");
		let cut = -1;
		if (q >= 0 && h >= 0) cut = Math.min(q, h);
		else if (q >= 0) cut = q;
		else if (h > 0) cut = h; // preserve leading "#" package subpath imports
		if (cut < 0) return { clean: specifier, suffix: "" };
		return { clean: specifier.slice(0, cut), suffix: specifier.slice(cut) };
	}

	function resolveFile(specifier: string, fromDir: string, conditions: string[], extraPaths?: string[]): string {
		if (specifier.startsWith("data:")) return specifier;
		const { clean } = splitQueryHash(specifier);
		specifier = clean;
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
			const searchRoots = extraPaths && extraPaths.length > 0 ? extraPaths : [fromDir];
			for (const baseDir of searchRoots) {
				const full = pathMod.resolve(baseDir, specifier);
				const found = tryFile(full) ?? tryDir(full, conditions);
				if (found) return found;
				if (/(?:^|\/)(?:@lydell\/)?node-pty(?:-[^/]+)?(?:\/|$)/.test(full) && "node-pty" in builtins) {
					return "node:node-pty";
				}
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

		const searchStarts = extraPaths && extraPaths.length > 0 ? [...extraPaths, fromDir] : [fromDir];
		for (const startDir of searchStarts) {
			let cur = pathMod.resolve(fromDir, startDir);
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
		}

		const err = new Error(`Cannot find package '${specifier}' imported from '${fromDir}'`) as Error & { code: string };
		err.code = "MODULE_NOT_FOUND";
		throw err;
	}

	function nodeModulePaths(from: string): string[] {
		const out: string[] = [];
		let cur = pathMod.resolve(from);
		for (;;) {
			if (pathMod.basename(cur) !== "node_modules") {
				out.push(pathMod.join(cur, "node_modules"));
			}
			const parent = pathMod.dirname(cur);
			if (parent === cur) break;
			cur = parent;
		}
		return out;
	}

	class NodeModule implements CjsModule {
		id: string;
		filename: string;
		exports: any;
		loaded: boolean;
		parent: CjsModule | null;
		children: CjsModule[];
		paths: string[];
		path: string;

		constructor(id = "", parent: CjsModule | null = null) {
			this.id = id;
			this.filename = id;
			this.exports = {};
			this.loaded = false;
			this.parent = parent;
			this.children = [];
			this.path = id ? pathMod.dirname(id) : getCwd();
			this.paths = nodeModulePaths(this.path);
		}

		require(specifier: string): any {
			return NodeModule._load(specifier, this, false);
		}

		static builtinModules: string[];
		static isBuiltin: (name: string) => boolean;
		static stripTypeScriptTypes = stripTypeScriptTypes;
		static createRequire: (filename: string | URL) => ReturnType<typeof makeRequire>;
		static registerHooks = () => ({ deregister: () => {} });
		static enableCompileCache = () => ({ status: 0 });
		static flushCompileCache = () => {};
		static syncBuiltinESMExports = () => {};
		static _cache: Record<string, CjsModule>;
		static _extensions: Record<string, (m: CjsModule, filename: string) => void>;
		static _nodeModulePaths = nodeModulePaths;
		static _resolveFilename: (
			request: string,
			parent?: { filename?: string; paths?: string[] } | null,
			isMain?: boolean,
			options?: { paths?: string[] },
		) => string;
		static _load: (request: string, parent?: CjsModule | null, isMain?: boolean) => any;
		static Module: typeof NodeModule;
		static default: typeof NodeModule;
	}

	NodeModule.Module = NodeModule;
	NodeModule.default = NodeModule;
	NodeModule._cache = cjsCache;
	NodeModule._extensions = {
		".js": () => {},
		".json": () => {},
		".node": () => { throw new Error("Native .node addons are not supported in kwjs"); },
	};
	NodeModule.builtinModules = Object.keys(builtins);
	NodeModule.isBuiltin = (name: string) => {
		const bare = name.startsWith("node:") ? name.slice(5) : name;
		return bare in builtins;
	};
	NodeModule._resolveFilename = (request, parent, _isMain, options) => {
		const fromDir = parent?.filename ? pathMod.dirname(parent.filename) : getCwd();
		return resolveFile(request, fromDir, ["node", "require", "default"], options?.paths);
	};
	NodeModule._load = (request, parent, _isMain) => {
		const fromDir = parent?.filename ? pathMod.dirname(parent.filename) : getCwd();
		return loadCjs(request, fromDir, parent ?? null);
	};

	function makeRequire(fromDir: string, parent: CjsModule | null = null) {
		const fallbackParent = parent ?? new NodeModule(pathMod.join(fromDir, "_"), null);
		const req = ((specifier: string) => {
			if (parent && parent instanceof NodeModule) return parent.require(specifier);
			return NodeModule.prototype.require.call(fallbackParent, specifier);
		}) as ((id: string) => any) & {
			resolve: ((id: string, opts?: { paths?: string[] }) => string) & { paths: (id: string) => string[] };
			cache: Record<string, CjsModule>;
			extensions: Record<string, (m: CjsModule, filename: string) => void>;
			main: CjsModule | undefined;
		};
		const resolveFn = ((id: string, opts?: { paths?: string[] }) =>
			NodeModule._resolveFilename(id, fallbackParent, false, opts)) as typeof req.resolve;
		resolveFn.paths = () => nodeModulePaths(fromDir);
		req.resolve = resolveFn;
		req.cache = cjsCache;
		req.extensions = NodeModule._extensions;
		req.main = undefined;
		return req;
	}

	NodeModule.createRequire = (filename: string | URL) => {
		let p: string;
		if (filename instanceof URL) p = decodeURIComponent(filename.pathname);
		else if (typeof filename === "string" && filename.startsWith("file://")) p = decodeURIComponent(new URL(filename).pathname);
		else p = filename;
		return makeRequire(pathMod.dirname(p), null);
	};

	function loadCjs(specifier: string, fromDir: string, parent: CjsModule | null = null): any {
		const resolved = NodeModule._resolveFilename(
			specifier,
			parent ?? { filename: pathMod.join(fromDir, "_") },
			false,
		);
		if (resolved.startsWith("node:")) {
			return builtins[resolved.slice(5)];
		}
		if (resolved.startsWith("node-pkg:")) {
			return { name: resolved.slice(9), version: "1.0.0" };
		}
		const cached = cjsCache[resolved];
		if (cached) return cached.exports;

		const mod = new NodeModule(resolved, parent);
		if (parent) parent.children.push(mod);
		cjsCache[resolved] = mod;

		try {
			const rawSrc = readText(resolved);
			if (resolved.endsWith(".json")) {
				mod.exports = JSON.parse(rawSrc);
				mod.loaded = true;
				return mod.exports;
			}
			const stripped = isTsPath(resolved) ? stripTypeScriptTypes(rawSrc) : rawSrc;
			const src = transformEsmSource(stripShebang(stripped), true);
			const dir = pathMod.dirname(resolved);
			const localRequire = makeRequire(dir, mod);
			const dynImport = async (spec: string) => loadEsm(spec, dir, false);
			const body = src + `\n//# sourceURL=${resolved}`;
			const wrapper = new NativeFunction(
				"exports", "require", "module", "__filename", "__dirname", "__dynamic_import__",
				body,
			);
			wrapper(mod.exports, localRequire, mod, resolved, dir, dynImport);
			mod.loaded = true;
			return mod.exports;
		} catch (e) {
			delete cjsCache[resolved];
			throw e;
		}
	}

	function loadEsm(
		specifier: string,
		fromDir: string,
		isEntry = false,
		fromKey?: string,
	): Promise<Record<string, unknown>> {
		if (specifier.startsWith("data:")) {
			const existingData = esmPromises.get(specifier);
			if (existingData) return existingData;
			const exportsObj: Record<string, unknown> = Object.create(null);
			Object.defineProperty(exportsObj, Symbol.toStringTag, { value: "Module" });
			loop?.beginAsync();
			const promise = (async () => {
				const comma = specifier.indexOf(",");
				if (comma < 0) throw new Error(`Invalid data URL: ${specifier}`);
				const meta = specifier.slice(5, comma);
				const payload = specifier.slice(comma + 1);
				const src = meta.includes(";base64")
					? utf8Dec.decode(Uint8Array.from(atob(payload), (c) => c.charCodeAt(0)))
					: decodeURIComponent(payload);
				const importMeta = {
					url: specifier,
					filename: undefined,
					dirname: undefined,
					main: false,
					resolve: (spec: string) => {
						const { suffix } = splitQueryHash(spec);
						const r = resolveFile(spec, fromDir, ["node", "import", "default"]);
						return r.startsWith("node:") || r.startsWith("data:") ? r : `file://${r}${suffix}`;
					},
				};
				const esmImport = (spec: string) => loadEsm(spec, fromDir, false, specifier);
				const dynImport = async (spec: string) => loadEsm(spec, fromDir, false);
				const transformed = transformEsmSource(src);
				const fn = new AsyncFunction(
					"__esm_import__", "__dynamic_import__", "__esm_exports__", "__import_meta__",
					"__esm_def__", "__esm_star__", "__esm_reexport__",
					transformed,
				);
				await fn(esmImport, dynImport, exportsObj, importMeta, esmDefault, esmStar, esmReexport);
				return exportsObj;
			})();
			esmPromises.set(specifier, promise);
			promise.then(
				() => { loop?.endAsync(); },
				() => {
					loop?.endAsync();
					esmPromises.delete(specifier);
				},
			);
			return promise;
		}

		const { suffix } = splitQueryHash(specifier);
		const resolved = resolveFile(specifier, fromDir, ["node", "import", "default"]);
		if (resolved.startsWith("node:")) {
			const b = builtins[resolved.slice(5)] as Record<string, unknown>;
			return Promise.resolve(b && (typeof b === "object" || typeof b === "function") ? { default: b, ...b } : { default: b });
		}
		const cacheKey = suffix ? `${resolved}${suffix}` : resolved;
		// Cycle detection over in-flight static dependency edges: breaks both single-root
		// (A -> B -> A) and concurrent-root (Promise.all([import(A), import(B)])) cycles
		// while still letting independent concurrent imports await module initialization.
		if (fromKey && inflightDeps.has(cacheKey) && hasDependencyCycle(fromKey, cacheKey)) {
			return Promise.resolve(esmExportsCache.get(cacheKey)!);
		}
		if (fromKey) {
			let deps = inflightDeps.get(fromKey);
			if (!deps) {
				deps = new Set();
				inflightDeps.set(fromKey, deps);
			}
			deps.add(cacheKey);
		}
		const existing = esmPromises.get(cacheKey);
		if (existing) return existing;

		const exportsObj: Record<string, unknown> = Object.create(null);
		Object.defineProperty(exportsObj, Symbol.toStringTag, { value: "Module" });
		esmExportsCache.set(cacheKey, exportsObj);
		inflightDeps.set(cacheKey, new Set());

		loop?.beginAsync();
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

			const dir = pathMod.dirname(resolved);
			const importMeta = {
				url: `file://${resolved}${suffix}`,
				filename: resolved,
				dirname: dir,
				main: isEntry,
				resolve: (spec: string) => {
					const { suffix: s } = splitQueryHash(spec);
					const r = resolveFile(spec, dir, ["node", "import", "default"]);
					return r.startsWith("node:") || r.startsWith("data:") ? r : `file://${r}${s}`;
				},
			};
			const esmImport = (spec: string) => loadEsm(spec, dir, false, cacheKey);
			const dynImport = async (spec: string) => loadEsm(spec, dir, false);
			const transformed = transformEsmSource(src) + `\n//# sourceURL=${resolved}`;
			const fn = new AsyncFunction(
				"__esm_import__", "__dynamic_import__", "__esm_exports__", "__import_meta__",
				"__esm_def__", "__esm_star__", "__esm_reexport__",
				transformed,
			);
			await fn(
				esmImport, dynImport, exportsObj, importMeta,
				esmDefault, esmStar, esmReexport,
			);
			return exportsObj;
		})();

		esmPromises.set(cacheKey, promise);
		promise.then(
			() => {
				inflightDeps.delete(cacheKey);
				loop?.endAsync();
			},
			() => {
				inflightDeps.delete(cacheKey);
				loop?.endAsync();
				esmPromises.delete(cacheKey);
				esmExportsCache.delete(cacheKey);
			},
		);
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
			const dynImport = async (spec: string) => loadEsm(spec, dir, false);
			const transformed = transformEsmSource(code);
			const fn = new AsyncFunction(
				"__esm_import__", "__dynamic_import__", "__esm_exports__", "__import_meta__",
				"__esm_def__", "__esm_star__", "__esm_reexport__",
				transformed,
			);
			await fn(
				esmImport, dynImport, exportsObj, importMeta,
				esmDefault, esmStar, esmReexport,
			);
			return;
		}
		const req = makeRequire(dir, null);
		const dynImport = async (spec: string) => loadEsm(spec, dir, false);
		const transformedCode = transformEsmSource(code, true);
		const body = opts.print ? `return (\n${transformedCode}\n);` : transformedCode;
		const fn = new NativeFunction("require", "__filename", "__dirname", "__dynamic_import__", body);
		const res = fn(req, `${dir}/[eval]`, dir, dynImport);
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

	const moduleBuiltin = NodeModule;
	builtins.module = moduleBuiltin;
	NodeModule.builtinModules = Object.keys(builtins);

	return { loadCjs, loadEsm, makeRequire, resolveFile, runEntryFile, runInlineCode, moduleBuiltin };
}
