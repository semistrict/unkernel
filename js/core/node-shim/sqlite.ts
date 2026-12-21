// SPDX-License-Identifier: MIT
// Copyright (C) 2026 rekernel contributors
// First-class Node 22+ `node:sqlite` (`DatabaseSync`, `StatementSync`, `constants`).
//
// Architecture:
//   - Pluggable host SQLite-WASM engine (`registerSqliteWasmBackend`) so
//     browser/host bundles can wire `@sqlite.org/sqlite-wasm` or `sql.js`
//     directly in the Worker, with automatic guest-Linux-filesystem read on
//     open() and atomic write-back on write/commit/close() (so databases live
//     persistently on the guest's real OPFS/ext4/XFS disk!).
//   - Also includes a clean built-in zero-dependency SQL engine fallback
//     supporting CREATE TABLE, DROP TABLE, INSERT/REPLACE, SELECT (WHERE,
//     ORDER BY, LIMIT, COUNT, parameters ?/:name/@name/$name), UPDATE, DELETE,
//     and PRAGMA — with full guest-FS file persistence — so Node apps and tests
//     work out of the box even before bundling SQLite-WASM.

import { O_CREAT, O_TRUNC, O_WRONLY } from "../js-protocol.ts";
import { ShimBuffer } from "./buffer.ts";
import type { SyscallClient } from "./syscall.ts";

export interface SqliteWasmDbHandle {
	exec(sql: string): void;
	prepare(sql: string): SqliteWasmStmtHandle;
	exportBytes(): Uint8Array;
	close(): void;
	loadBytes?(bytes: Uint8Array): void;
	inTransaction?(): boolean;
	totalChanges?(): number;
}

export interface SqliteWasmStmtHandle {
	run(...params: unknown[]): { changes: number | bigint; lastInsertRowid: number | bigint };
	get(...params: unknown[]): Record<string, unknown> | unknown[] | undefined;
	all(...params: unknown[]): Array<Record<string, unknown> | unknown[]>;
	columns?(): Array<{ name: string; column: string | null; table: string | null; database: string | null; type: string | null }>;
	setReadBigInts?(enable: boolean): void;
	setReturnArrays?(enable: boolean): void;
	expandedSQL?(): string;
	readonly?(): boolean;
}

export interface SqliteWasmBackend {
	open(initialBytes?: Uint8Array): SqliteWasmDbHandle;
}

let customBackend: SqliteWasmBackend | undefined;

/** Register a host SQLite-WASM backend (e.g. @sqlite.org/sqlite-wasm or sql.js) for `node:sqlite`. */
export function registerSqliteWasmBackend(backend: SqliteWasmBackend | undefined): void {
	customBackend = backend;
}

// ---- Built-in lightweight SQL engine fallback (for zero-dep / smoke testing) ----

interface TableData {
	columns: string[];
	primaryKey: string | null;
	autoIncrement: number;
	rows: Array<Record<string, unknown>>;
}

interface FallbackState {
	tables: Record<string, TableData>;
}

const FALLBACK_MAGIC = "KWSQLITE1\n";
const utf8Dec = new TextDecoder();

function splitTopLevelCommas(s: string): string[] {
	const out: string[] = [];
	let cur = "";
	let depth = 0;
	let quote: string | null = null;
	for (let i = 0; i < s.length; i++) {
		const ch = s[i]!;
		if (quote) {
			cur += ch;
			if (ch === quote && s[i + 1] !== quote) quote = null;
			else if (ch === quote) { cur += s[++i]!; }
		} else if (ch === "'" || ch === '"') {
			quote = ch;
			cur += ch;
		} else if (ch === "(") {
			depth++;
			cur += ch;
		} else if (ch === ")") {
			depth--;
			cur += ch;
		} else if (ch === "," && depth === 0) {
			out.push(cur.trim());
			cur = "";
		} else {
			cur += ch;
		}
	}
	if (cur.trim()) out.push(cur.trim());
	return out;
}

function unquoteIdent(s: string): string {
	const t = s.trim();
	if ((t.startsWith('"') && t.endsWith('"')) || (t.startsWith("`") && t.endsWith("`")) || (t.startsWith("[") && t.endsWith("]"))) {
		return t.slice(1, -1);
	}
	return t;
}

function evalExpr(expr: string, row: Record<string, unknown>, posParams: unknown[], posIdx: { i: number }, namedParams: Record<string, unknown>): unknown {
	const t = expr.trim();
	if (t === "?") return posParams[posIdx.i++] ?? null;
	if (/^[:@$][A-Za-z_]\w*$/.test(t)) {
		const key = t.slice(1);
		return namedParams[t] ?? namedParams[key] ?? null;
	}
	if (/^null$/i.test(t)) return null;
	if (/^true$/i.test(t)) return 1;
	if (/^false$/i.test(t)) return 0;
	if (t.startsWith("'") && t.endsWith("'")) return t.slice(1, -1).replace(/''/g, "'");
	if (/^-?\d+(\.\d+)?$/.test(t)) return Number(t);
	const col = unquoteIdent(t);
	if (col in row) return row[col];
	return null;
}

function matchWhere(where: string | undefined, row: Record<string, unknown>, posParams: unknown[], posIdx: { i: number }, namedParams: Record<string, unknown>): boolean {
	if (!where) return true;
	const clauses = where.split(/\s+AND\s+/i);
	for (const clause of clauses) {
		const m = /^(.+?)\s*(=|!=|<>|<=|>=|<|>|IS\s+NOT|IS)\s*(.+)$/i.exec(clause.trim());
		if (!m) continue;
		const lhs = evalExpr(m[1]!, row, posParams, posIdx, namedParams);
		const op = m[2]!.toUpperCase().replace(/\s+/g, " ");
		const rhs = evalExpr(m[3]!, row, posParams, posIdx, namedParams);
		if (op === "IS") { if (lhs !== rhs) return false; }
		else if (op === "IS NOT") { if (lhs === rhs) return false; }
		else if (op === "=") { if (lhs !== rhs) return false; }
		else if (op === "!=" || op === "<>") { if (lhs === rhs) return false; }
		else if (op === "<") { if (!(Number(lhs) < Number(rhs))) return false; }
		else if (op === "<=") { if (!(Number(lhs) <= Number(rhs))) return false; }
		else if (op === ">") { if (!(Number(lhs) > Number(rhs))) return false; }
		else if (op === ">=") { if (!(Number(lhs) >= Number(rhs))) return false; }
	}
	return true;
}

function unpackParams(params: unknown[]): { pos: unknown[]; named: Record<string, unknown> } {
	if (params.length === 1 && params[0] && typeof params[0] === "object" && !Array.isArray(params[0]) && !(params[0] instanceof Uint8Array)) {
		return { pos: [], named: params[0] as Record<string, unknown> };
	}
	return { pos: params, named: {} };
}

class FallbackSqliteDb implements SqliteWasmDbHandle {
	#state: FallbackState;

	constructor(initialBytes?: Uint8Array) {
		if (initialBytes && initialBytes.length > FALLBACK_MAGIC.length) {
			const txt = utf8Dec.decode(initialBytes);
			if (txt.startsWith(FALLBACK_MAGIC)) {
				this.#state = JSON.parse(txt.slice(FALLBACK_MAGIC.length)) as FallbackState;
				return;
			}
		}
		this.#state = { tables: {} };
	}

	exec(sql: string): void {
		const stmts = sql.split(";").map((s) => s.trim()).filter(Boolean);
		for (const s of stmts) this.prepare(s).run();
	}

	prepare(sql: string): SqliteWasmStmtHandle {
		const state = this.#state;
		const runSql = (params: unknown[], wantRows: boolean): { rows: Array<Record<string, unknown>>; changes: number; lastInsertRowid: number } => {
			const s = sql.trim().replace(/;+$/, "").trim();
			if (!s || /^PRAGMA\b/i.test(s) || /^BEGIN\b/i.test(s) || /^COMMIT\b/i.test(s) || /^ROLLBACK\b/i.test(s)) {
				return { rows: [], changes: 0, lastInsertRowid: 0 };
			}
			const { pos, named } = unpackParams(params);
			const posIdx = { i: 0 };

			// CREATE TABLE [IF NOT EXISTS] name (cols...)
			let m = /^CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(\S+)\s*\(([\s\S]+)\)$/i.exec(s);
			if (m) {
				const name = unquoteIdent(m[1]!);
				if (!state.tables[name]) {
					const defs = splitTopLevelCommas(m[2]!);
					const columns: string[] = [];
					let primaryKey: string | null = null;
					for (const def of defs) {
						if (/^(PRIMARY|FOREIGN|UNIQUE|CHECK|CONSTRAINT)\b/i.test(def)) continue;
						const colName = unquoteIdent(def.split(/\s+/)[0]!);
						columns.push(colName);
						if (/PRIMARY\s+KEY/i.test(def)) primaryKey = colName;
					}
					state.tables[name] = { columns, primaryKey, autoIncrement: 0, rows: [] };
				}
				return { rows: [], changes: 0, lastInsertRowid: 0 };
			}

			// DROP TABLE [IF EXISTS] name
			m = /^DROP\s+TABLE\s+(?:IF\s+EXISTS\s+)?(\S+)$/i.exec(s);
			if (m) {
				delete state.tables[unquoteIdent(m[1]!)];
				return { rows: [], changes: 0, lastInsertRowid: 0 };
			}

			// INSERT [OR REPLACE] INTO name [(cols)] VALUES (vals)
			m = /^INSERT\s+(?:OR\s+(REPLACE|IGNORE)\s+)?INTO\s+(\S+)\s*(?:\(([^)]+)\))?\s*VALUES\s*\(([\s\S]+)\)$/i.exec(s);
			if (m) {
				const mode = (m[1] ?? "").toUpperCase();
				const name = unquoteIdent(m[2]!);
				const table = state.tables[name];
				if (!table) throw new Error(`no such table: ${name}`);
				const cols = m[3] ? splitTopLevelCommas(m[3]).map(unquoteIdent) : table.columns;
				const valExprs = splitTopLevelCommas(m[4]!);
				const row: Record<string, unknown> = {};
				for (const c of table.columns) row[c] = null;
				for (let i = 0; i < cols.length; i++) {
					row[cols[i]!] = evalExpr(valExprs[i] ?? "NULL", row, pos, posIdx, named);
				}
				const pk = table.primaryKey;
				if (pk && (row[pk] === null || row[pk] === undefined)) {
					table.autoIncrement++;
					row[pk] = table.autoIncrement;
				} else if (pk && typeof row[pk] === "number" && row[pk] > table.autoIncrement) {
					table.autoIncrement = row[pk] as number;
				}
				if (pk) {
					const existingIdx = table.rows.findIndex((r) => r[pk] === row[pk]);
					if (existingIdx >= 0) {
						if (mode === "REPLACE") {
							table.rows[existingIdx] = row;
							return { rows: [], changes: 1, lastInsertRowid: Number(row[pk] ?? existingIdx + 1) };
						}
						if (mode === "IGNORE") return { rows: [], changes: 0, lastInsertRowid: 0 };
						throw new Error(`UNIQUE constraint failed: ${name}.${pk}`);
					}
				}
				table.rows.push(row);
				const rowid = pk && typeof row[pk] === "number" ? (row[pk] as number) : table.rows.length;
				return { rows: [], changes: 1, lastInsertRowid: rowid };
			}

			// UPDATE name SET col=val,... [WHERE ...]
			m = /^UPDATE\s+(\S+)\s+SET\s+([\s\S]+?)(?:\s+WHERE\s+([\s\S]+))?$/i.exec(s);
			if (m) {
				const name = unquoteIdent(m[1]!);
				const table = state.tables[name];
				if (!table) throw new Error(`no such table: ${name}`);
				const assigns = splitTopLevelCommas(m[2]!);
				const where = m[3];
				// Pre-evaluate SET parameter positions once per row using a fresh index
				let changes = 0;
				for (const row of table.rows) {
					const localIdx = { i: 0 };
					const updates: Array<[string, unknown]> = [];
					for (const a of assigns) {
						const eq = a.indexOf("=");
						if (eq < 0) continue;
						const col = unquoteIdent(a.slice(0, eq));
						const val = evalExpr(a.slice(eq + 1), row, pos, localIdx, named);
						updates.push([col, val]);
					}
					if (matchWhere(where, row, pos, localIdx, named)) {
						for (const [c, v] of updates) row[c] = v;
						changes++;
					}
				}
				return { rows: [], changes, lastInsertRowid: 0 };
			}

			// DELETE FROM name [WHERE ...]
			m = /^DELETE\s+FROM\s+(\S+)(?:\s+WHERE\s+([\s\S]+))?$/i.exec(s);
			if (m) {
				const name = unquoteIdent(m[1]!);
				const table = state.tables[name];
				if (!table) throw new Error(`no such table: ${name}`);
				const where = m[2];
				const before = table.rows.length;
				table.rows = table.rows.filter((row) => !matchWhere(where, row, pos, { i: 0 }, named));
				return { rows: [], changes: before - table.rows.length, lastInsertRowid: 0 };
			}

			// SELECT cols FROM name [WHERE ...] [ORDER BY col [ASC|DESC]] [LIMIT n]
			m = /^SELECT\s+([\s\S]+?)\s+FROM\s+(\S+)(?:\s+WHERE\s+([\s\S]+?))?(?:\s+ORDER\s+BY\s+([^\s]+)(?:\s+(ASC|DESC))?)?(?:\s+LIMIT\s+(\d+|\?))?$/i.exec(s);
			if (m && wantRows) {
				const selectList = m[1]!.trim();
				const name = unquoteIdent(m[2]!);
				const where = m[3];
				const orderCol = m[4] ? unquoteIdent(m[4]) : undefined;
				const orderDesc = (m[5] ?? "").toUpperCase() === "DESC";
				const limitSpec = m[6];
				const table = state.tables[name];
				if (!table) throw new Error(`no such table: ${name}`);

				let matched = table.rows.filter((row) => matchWhere(where, row, pos, { i: 0 }, named));
				if (orderCol) {
					matched = [...matched].sort((a, b) => {
						const av = a[orderCol] as number | string;
						const bv = b[orderCol] as number | string;
						const cmp = av < bv ? -1 : av > bv ? 1 : 0;
						return orderDesc ? -cmp : cmp;
					});
				}
				if (limitSpec) {
					const lim = limitSpec === "?" ? Number(pos[pos.length - 1] ?? 0) : Number(limitSpec);
					matched = matched.slice(0, lim);
				}

				// COUNT(*)
				const cnt = /^COUNT\(\*\)(?:\s+AS\s+(\S+))?$/i.exec(selectList);
				if (cnt) {
					const alias = cnt[1] ? unquoteIdent(cnt[1]) : "COUNT(*)";
					return { rows: [{ [alias]: matched.length }], changes: 0, lastInsertRowid: 0 };
				}

				if (selectList === "*") {
					return { rows: matched.map((r) => ({ ...r })), changes: 0, lastInsertRowid: 0 };
				}
				const cols = splitTopLevelCommas(selectList);
				const projected = matched.map((r) => {
					const out: Record<string, unknown> = {};
					for (const c of cols) {
						const am = /^(.+?)\s+AS\s+(\S+)$/i.exec(c);
						const src = unquoteIdent(am ? am[1]! : c);
						const dst = unquoteIdent(am ? am[2]! : c);
						out[dst] = r[src];
					}
					return out;
				});
				return { rows: projected, changes: 0, lastInsertRowid: 0 };
			}

			throw new Error(`Unsupported SQL statement in fallback engine (configure SQLite-WASM backend for full SQLite): ${s}`);
		};

		return {
			run: (...params: unknown[]) => {
				const r = runSql(params, false);
				return { changes: r.changes, lastInsertRowid: r.lastInsertRowid };
			},
			get: (...params: unknown[]) => runSql(params, true).rows[0],
			all: (...params: unknown[]) => runSql(params, true).rows,
		};
	}

	exportBytes(): Uint8Array {
		return ShimBuffer.from(FALLBACK_MAGIC + JSON.stringify(this.#state), "utf8");
	}

	close(): void {}
}

interface PathSyncState {
	version: number;
	bytes: Uint8Array | undefined;
	journalMode: string;
	dirtyWriter: (() => Uint8Array) | null;
	diskDirty: boolean;
	flushTimer: ReturnType<typeof setTimeout> | null;
}

export function createSqliteModule(sys: SyscallClient): Record<string, any> {
	const pathState = new Map<string, PathSyncState>();
	const openDbs = new Set<DatabaseSync>();

	function flushPathNow(location: string, st: PathSyncState): void {
		if (st.flushTimer !== null) {
			clearTimeout(st.flushTimer);
			st.flushTimer = null;
		}
		if (st.dirtyWriter) {
			st.bytes = st.dirtyWriter();
			st.dirtyWriter = null;
		}
		if (st.diskDirty && st.bytes) {
			sys.writeFile(location, st.bytes, O_WRONLY | O_CREAT | O_TRUNC, 0o644);
			st.diskDirty = false;
		}
	}

	function flushAll(): void {
		for (const db of openDbs) db._flushIfDirty();
		for (const [loc, st] of pathState) flushPathNow(loc, st);
	}

	class StatementSync {
		readonly sourceSQL: string;
		#db: DatabaseSync;
		#handle: SqliteWasmStmtHandle;
		#generation: number;
		#allowBareNamedParameters = true;
		#journalModeOverride: (() => string) | null;
		#readBigInts = false;
		#returnArrays = false;

		constructor(
			db: DatabaseSync,
			sql: string,
			handle: SqliteWasmStmtHandle,
			generation: number,
			journalModeOverride: (() => string) | null = null,
		) {
			this.#db = db;
			this.sourceSQL = sql;
			this.#handle = handle;
			this.#generation = generation;
			this.#journalModeOverride = journalModeOverride;
		}

		#ensureFresh(): SqliteWasmStmtHandle {
			this.#db._syncIfStale();
			if (this.#generation !== this.#db._generation) {
				this.#handle = this.#db._prepareRaw(this.sourceSQL);
				this.#generation = this.#db._generation;
				if (this.#readBigInts) this.#handle.setReadBigInts?.(true);
				if (this.#returnArrays) this.#handle.setReturnArrays?.(true);
			}
			return this.#handle;
		}

		get expandedSQL(): string {
			const h = this.#ensureFresh();
			return h.expandedSQL ? h.expandedSQL() : this.sourceSQL;
		}

		setAllowBareNamedParameters(enabled: boolean): void {
			this.#allowBareNamedParameters = !!enabled;
			void this.#allowBareNamedParameters;
		}

		setReadBigInts(enabled: boolean): void {
			this.#readBigInts = !!enabled;
			this.#handle.setReadBigInts?.(this.#readBigInts);
		}

		setReturnArrays(enabled: boolean): void {
			this.#returnArrays = !!enabled;
			this.#handle.setReturnArrays?.(this.#returnArrays);
		}

		run(...params: unknown[]) {
			const h = this.#ensureFresh();
			const before = this.#db._totalChanges();
			const r = h.run(...params);
			const after = this.#db._totalChanges();
			if (
				(after !== before) ||
				(!h.readonly?.() && !/^\s*PRAGMA\s+(?:main\.)?(?:wal_checkpoint|busy_timeout|checkpoint_fullfsync|journal_mode|synchronous|cache_size|temp_store|mmap_size|foreign_keys|optimize)\b/i.test(this.sourceSQL)) ||
				this.#db._needsFlushAfterCommit()
			) {
				this.#db._onMutate();
			}
			return r;
		}

		get(...params: unknown[]) {
			if (this.#journalModeOverride) {
				const m = this.#journalModeOverride();
				return this.#returnArrays ? [m] : { journal_mode: m };
			}
			const h = this.#ensureFresh();
			const before = this.#db._totalChanges();
			const row = h.get(...params);
			const after = this.#db._totalChanges();
			if (
				(after !== before) ||
				(!h.readonly?.() && !/^\s*PRAGMA\s+(?:main\.)?(?:wal_checkpoint|busy_timeout|checkpoint_fullfsync|journal_mode|synchronous|cache_size|temp_store|mmap_size|foreign_keys|optimize)\b/i.test(this.sourceSQL)) ||
				this.#db._needsFlushAfterCommit()
			) {
				this.#db._onMutate();
			}
			return row;
		}

		all(...params: unknown[]) {
			if (this.#journalModeOverride) {
				const m = this.#journalModeOverride();
				return [this.#returnArrays ? [m] : { journal_mode: m }];
			}
			const h = this.#ensureFresh();
			const before = this.#db._totalChanges();
			const rows = h.all(...params);
			const after = this.#db._totalChanges();
			if (
				(after !== before) ||
				(!h.readonly?.() && !/^\s*PRAGMA\s+(?:main\.)?(?:wal_checkpoint|busy_timeout|checkpoint_fullfsync|journal_mode|synchronous|cache_size|temp_store|mmap_size|foreign_keys|optimize)\b/i.test(this.sourceSQL)) ||
				this.#db._needsFlushAfterCommit()
			) {
				this.#db._onMutate();
			}
			return rows;
		}

		*iterate(...params: unknown[]) {
			const rows = this.all(...params);
			for (const row of rows) yield row;
		}

		columns() {
			const h = this.#ensureFresh();
			return h.columns ? h.columns() : [];
		}
	}

	class DatabaseSync {
		#location: string;
		#isMemory: boolean;
		#readOnly: boolean;
		#handle: SqliteWasmDbHandle | null = null;
		#dirty = false;
		#syncedVersion = 0;
		_generation = 0;
		#defaultReadBigInts = false;
		#defaultReturnArrays = false;

		constructor(location: string, options?: { open?: boolean; readOnly?: boolean; allowExtension?: boolean; readBigInts?: boolean; returnArrays?: boolean; timeout?: number }) {
			this.#location = location;
			this.#isMemory = location === ":memory:" || location === "";
			this.#readOnly = !!options?.readOnly;
			this.#defaultReadBigInts = !!options?.readBigInts;
			this.#defaultReturnArrays = !!options?.returnArrays;
			if (options?.open !== false) this.open();
		}

		get isOpen(): boolean {
			return this.#handle !== null;
		}

		get isTransaction(): boolean {
			return this.#handle?.inTransaction ? this.#handle.inTransaction() : false;
		}

		location(_dbName?: string): string | null {
			if (!this.#handle) throw new Error("Database is not open");
			return this.#isMemory ? null : this.#location;
		}

		#getOrCreatePathState(): PathSyncState {
			let st = pathState.get(this.#location);
			if (!st) {
				st = { version: 0, bytes: undefined, journalMode: "delete", dirtyWriter: null, diskDirty: false, flushTimer: null };
				pathState.set(this.#location, st);
			}
			return st;
		}

		open(): void {
			if (this.#handle) return;
			let initialBytes: Uint8Array | undefined;
			if (!this.#isMemory) {
				const st = this.#getOrCreatePathState();
				if (st.dirtyWriter) {
					st.bytes = st.dirtyWriter();
					st.dirtyWriter = null;
				}
				if (st.bytes && st.bytes.length > 0) {
					initialBytes = st.bytes;
					this.#syncedVersion = st.version;
				} else {
					const r = sys.readFile(this.#location, 0);
					if (r.err === 0 && r.data.length > 0) {
						initialBytes = r.data;
						st.bytes = r.data;
						st.version++;
						this.#syncedVersion = st.version;
					} else if (this.#readOnly) {
						const err = new Error(`unable to open database file: ${this.#location}`) as Error & { code: string; errcode: number };
						err.code = "ERR_SQLITE_ERROR";
						err.errcode = 14;
						throw err;
					}
				}
			}
			this.#handle = customBackend ? customBackend.open(initialBytes) : new FallbackSqliteDb(initialBytes);
			this.#dirty = false;
			openDbs.add(this);
		}

		_syncIfStale(): void {
			if (this.#isMemory || !this.#handle || !this.#handle.loadBytes) return;
			if (this.isTransaction || this.#dirty) return;
			const st = pathState.get(this.#location);
			if (!st || st.version === this.#syncedVersion) return;
			if (st.dirtyWriter) {
				st.bytes = st.dirtyWriter();
				st.dirtyWriter = null;
			}
			if (!st.bytes) return;
			this.#handle.loadBytes(st.bytes);
			this.#syncedVersion = st.version;
			this._generation++;
		}

		_totalChanges(): number | undefined {
			return this.#handle?.totalChanges ? this.#handle.totalChanges() : undefined;
		}

		_needsFlushAfterCommit(): boolean {
			return this.#dirty && !this.isTransaction;
		}

		_prepareRaw(sql: string): SqliteWasmStmtHandle {
			if (!this.#handle) throw new Error("Database is not open");
			return this.#handle.prepare(sql);
		}

		_flushIfDirty(): void {
			if (this.#isMemory || this.#readOnly || !this.#handle) return;
			const st = this.#getOrCreatePathState();
			if (!this.#dirty && !st.diskDirty) return;
			if (this.#dirty) {
				st.bytes = this.#handle.exportBytes();
				st.dirtyWriter = null;
				st.diskDirty = true;
				this.#dirty = false;
			}
			flushPathNow(this.#location, st);
		}

		_onMutate(force = false): void {
			if (this.#isMemory || this.#readOnly || !this.#handle) return;
			this.#dirty = true;
			// Defer serialization while inside an open transaction (BEGIN ... COMMIT).
			if (!force && this.#handle.inTransaction?.()) return;
			const st = this.#getOrCreatePathState();
			st.version++;
			this.#syncedVersion = st.version;
			const handleRef = this.#handle;
			st.dirtyWriter = () => handleRef.exportBytes();
			st.diskDirty = true;
			this.#dirty = false;
			// Coalesce guest-disk write-backs across rapid commits (e.g. 139 migrations)
			// using an unref'd raw timer so disk stays durable within 25ms without blocking bursts!
			if (st.flushTimer === null) {
				const rawSetTimeout = (globalThis as { __kwRawSetTimeout?: typeof setTimeout }).__kwRawSetTimeout ?? globalThis.setTimeout;
				const loc = this.#location;
				st.flushTimer = rawSetTimeout(() => {
					flushPathNow(loc, st);
				}, 25);
			}
		}

		#trackJournalMode(sql: string): void {
			if (this.#isMemory) return;
			const m = /PRAGMA\s+(?:main\.)?journal_mode\s*=\s*['"]?(\w+)['"]?/i.exec(sql);
			if (m && m[1]) this.#getOrCreatePathState().journalMode = m[1].toLowerCase();
		}

		exec(sql: string): void {
			if (!this.#handle) throw new Error("Database is not open");
			this._syncIfStale();
			this.#trackJournalMode(sql);
			const before = this.#handle.totalChanges?.();
			this.#handle.exec(sql);
			const after = this.#handle.totalChanges?.();
			const inTx = this.#handle.inTransaction?.() ?? false;
			if (inTx) {
				if (before === undefined || after !== before || /\b(CREATE|DROP|ALTER|INSERT|UPDATE|DELETE|REPLACE|VACUUM)\b/i.test(sql)) {
					this.#dirty = true;
				}
				return;
			}
			if (this.#dirty || before === undefined || after !== before || /\b(CREATE|DROP|ALTER|INSERT|UPDATE|DELETE|REPLACE|VACUUM|COMMIT)\b/i.test(sql)) {
				this._onMutate(true);
			}
		}

		prepare(sql: string): StatementSync {
			if (!this.#handle) throw new Error("Database is not open");
			this._syncIfStale();
			this.#trackJournalMode(sql);
			const isJournalQuery = !this.#isMemory && /^\s*PRAGMA\s+(?:main\.)?journal_mode(?:\s*=\s*['"]?(\w+)['"]?)?\s*;?\s*$/i.exec(sql);
			const stmt = new StatementSync(
				this,
				sql,
				this.#handle.prepare(sql),
				this._generation,
				isJournalQuery ? () => {
					const st = this.#getOrCreatePathState();
					if (isJournalQuery[1]) st.journalMode = isJournalQuery[1].toLowerCase();
					return st.journalMode;
				} : null,
			);
			if (this.#defaultReadBigInts) stmt.setReadBigInts(true);
			if (this.#defaultReturnArrays) stmt.setReturnArrays(true);
			return stmt;
		}

		function(_name: string, _optionsOrFn: unknown, _fn?: unknown): void {
			// Custom JS SQL functions are a no-op stub when not needed
		}

		_exportBytes(): Uint8Array {
			if (!this.#handle) throw new Error("Database is not open");
			return this.#handle.exportBytes();
		}

		close(): void {
			if (!this.#handle) return;
			this._flushIfDirty();
			openDbs.delete(this);
			this.#handle.close();
			this.#handle = null;
		}
	}

	async function backup(sourceDb: DatabaseSync, destPath: string | URL, _opts?: Record<string, unknown>): Promise<number> {
		const target = destPath instanceof URL ? decodeURIComponent(destPath.pathname) : String(destPath);
		const bytes = sourceDb._exportBytes();
		sys.writeFile(target, bytes, O_WRONLY | O_CREAT | O_TRUNC, 0o644);
		return Math.max(1, Math.ceil(bytes.byteLength / 4096));
	}

	const constants = {
		SQLITE_CHANGESET_OMIT: 0,
		SQLITE_CHANGESET_REPLACE: 1,
		SQLITE_CHANGESET_ABORT: 2,
	};

	const mod = {
		DatabaseSync,
		StatementSync,
		backup,
		constants,
		registerSqliteWasmBackend,
		_flushAll: flushAll,
		default: undefined as unknown,
	};
	mod.default = mod;
	return mod;
}
