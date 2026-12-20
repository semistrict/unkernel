// SPDX-License-Identifier: MIT
// Copyright (C) 2026 rekernel contributors
// Universal SQLite 3.51.3 WebAssembly backend (zero node: imports, runs
// identically in browser Web Workers and Node worker_threads).
// Implements `SqliteWasmBackend` for `node:sqlite` (`DatabaseSync` /
// `StatementSync`) with full JSON1, FTS5, CTEs, transactions, and real SQLite
// binary serialization persisted onto the guest Linux OPFS/ext4 filesystem.

import { ShimBuffer } from "./buffer.ts";
import type { SqliteWasmBackend, SqliteWasmDbHandle, SqliteWasmStmtHandle } from "./sqlite.ts";

const utf8Enc = new TextEncoder();
const utf8Dec = new TextDecoder();

const SQLITE_OK = 0;
const SQLITE_ROW = 100;
const SQLITE_DONE = 101;

const SQLITE_INTEGER = 1;
const SQLITE_FLOAT = 2;
const SQLITE_TEXT = 3;
const SQLITE_BLOB = 4;
const SQLITE_NULL = 5;

interface SqliteWasmExports {
	memory: WebAssembly.Memory;
	_initialize?: () => void;
	kw_alloc(n: number): number;
	kw_free(p: number): void;
	kw_sqlite_free(p: number): void;
	kw_open(): number;
	kw_load_bytes(db: number, ptr: number, len: number): number;
	kw_save_bytes(db: number, outLenPtr: number): number;
	kw_close(db: number): number;
	kw_exec(db: number, sqlPtr: number): number;
	kw_errmsg(db: number): number;
	kw_changes(db: number): number;
	kw_last_insert_rowid(db: number): bigint;
	kw_prepare(db: number, sqlPtr: number, len: number, outStmtPtr: number): number;
	kw_finalize(stmt: number): number;
	kw_reset(stmt: number): number;
	kw_clear_bindings(stmt: number): number;
	kw_bind_param_count(stmt: number): number;
	kw_bind_param_index(stmt: number, namePtr: number): number;
	kw_bind_null(stmt: number, idx: number): number;
	kw_bind_int64(stmt: number, idx: number, v: bigint): number;
	kw_bind_double(stmt: number, idx: number, v: number): number;
	kw_bind_text(stmt: number, idx: number, ptr: number, len: number): number;
	kw_bind_blob(stmt: number, idx: number, ptr: number, len: number): number;
	kw_step(stmt: number): number;
	kw_column_count(stmt: number): number;
	kw_column_name(stmt: number, i: number): number;
	kw_column_type(stmt: number, i: number): number;
	kw_column_int64(stmt: number, i: number): bigint;
	kw_column_double(stmt: number, i: number): number;
	kw_column_text(stmt: number, i: number): number;
	kw_column_blob(stmt: number, i: number): number;
	kw_column_bytes(stmt: number, i: number): number;
	kw_expanded_sql(stmt: number): number;
	kw_stmt_readonly(stmt: number): number;
	kw_get_autocommit(db: number): number;
	kw_total_changes(db: number): number;
}

/** Minimal universal WASI preview1 shim for SQLite3 reactor module. */
function makeMinimalWasi(getMem: () => WebAssembly.Memory) {
	const dv = () => new DataView(getMem().buffer);
	const u8 = () => new Uint8Array(getMem().buffer);
	return {
		args_sizes_get: (c: number, b: number) => { dv().setUint32(c, 0, true); dv().setUint32(b, 0, true); return 0; },
		args_get: () => 0,
		environ_sizes_get: (c: number, b: number) => { dv().setUint32(c, 0, true); dv().setUint32(b, 0, true); return 0; },
		environ_get: () => 0,
		clock_time_get: (_id: number, _prec: bigint, out: number) => {
			dv().setBigUint64(out, BigInt(Date.now()) * 1_000_000n, true);
			return 0;
		},
		clock_res_get: (_id: number, out: number) => {
			dv().setBigUint64(out, 1_000_000n, true);
			return 0;
		},
		random_get: (buf: number, len: number) => {
			const mem = u8();
			for (let off = 0; off < len; off += 65536) {
				crypto.getRandomValues(mem.subarray(buf + off, buf + Math.min(len, off + 65536)));
			}
			return 0;
		},
		fd_write: (_fd: number, iovs: number, n: number, outN: number) => {
			let total = 0;
			const d = dv();
			for (let i = 0; i < n; i++) total += d.getUint32(iovs + i * 8 + 4, true);
			d.setUint32(outN, total, true);
			return 0;
		},
		fd_read: (_fd: number, _iovs: number, _n: number, outN: number) => { dv().setUint32(outN, 0, true); return 0; },
		fd_close: () => 0,
		fd_seek: () => 29,
		fd_fdstat_get: () => 8,
		fd_prestat_get: () => 8,
		fd_prestat_dir_name: () => 8,
		fd_filestat_get: () => 8,
		fd_sync: () => 0,
		fd_datasync: () => 0,
		path_open: () => 44,
		path_filestat_get: () => 44,
		path_unlink_file: () => 44,
		path_create_directory: () => 44,
		path_remove_directory: () => 44,
		path_rename: () => 44,
		path_readlink: () => 44,
		poll_oneoff: () => 52,
		sched_yield: () => 0,
		proc_exit: (code: number) => { throw new Error(`sqlite3.wasm proc_exit(${code})`); },
	};
}

function createSqliteInstance(module: WebAssembly.Module): SqliteWasmExports {
	let mem!: WebAssembly.Memory;
	const wasiBase = makeMinimalWasi(() => mem) as Record<string, (...a: any[]) => any>;
	const wasiProxy = new Proxy(wasiBase, {
		get(target, prop: string) {
			return prop in target ? target[prop] : () => 52;
		},
	});
	const imports: WebAssembly.Imports = {
		wasi_snapshot_preview1: wasiProxy as unknown as WebAssembly.ModuleImports,
	};
	const inst = new WebAssembly.Instance(module, imports);
	const exp = inst.exports as unknown as SqliteWasmExports;
	mem = exp.memory;
	exp._initialize?.();
	return exp;
}

/** Create a universal `SqliteWasmBackend` from a compiled `sqlite3.wasm` WebAssembly.Module. */
export function createSqliteWasmBackend(module: WebAssembly.Module): SqliteWasmBackend {
	return {
		open(initialBytes?: Uint8Array): SqliteWasmDbHandle {
			const exp = createSqliteInstance(module);
			const u8 = () => new Uint8Array(exp.memory.buffer);
			const dv = () => new DataView(exp.memory.buffer);

			const readCStr = (ptr: number): string => {
				if (!ptr) return "";
				const mem = u8();
				let end = ptr;
				while (end < mem.length && mem[end] !== 0) end++;
				return utf8Dec.decode(mem.subarray(ptr, end));
			};

			const allocStr = (s: string): { ptr: number; len: number } => {
				const bytes = utf8Enc.encode(s);
				const ptr = exp.kw_alloc(bytes.length + 1);
				if (!ptr) throw new Error("sqlite3.wasm out of memory");
				u8().set(bytes, ptr);
				u8()[ptr + bytes.length] = 0;
				return { ptr, len: bytes.length };
			};

			const throwSqliteErr = (rc: number): never => {
				const msg = readCStr(exp.kw_errmsg(db)) || `SQLite error ${rc}`;
				const err = new Error(msg) as Error & { code: string; errcode: number };
				err.code = "ERR_SQLITE_ERROR";
				err.errcode = rc;
				throw err;
			};

			let db = exp.kw_open();
			if (!db) throw new Error("sqlite3_open failed");

			if (initialBytes && initialBytes.length > 0) {
				const ptr = exp.kw_alloc(initialBytes.length);
				if (!ptr) throw new Error("sqlite3.wasm out of memory");
				u8().set(initialBytes, ptr);
				const rc = exp.kw_load_bytes(db, ptr, initialBytes.length);
				exp.kw_free(ptr);
				if (rc !== SQLITE_OK) throwSqliteErr(rc);
			}

			const openStmts = new Set<number>();

			const bindValue = (stmt: number, idx: number, val: unknown): void => {
				let rc: number;
				if (val === null || val === undefined) {
					rc = exp.kw_bind_null(stmt, idx);
				} else if (typeof val === "bigint") {
					rc = exp.kw_bind_int64(stmt, idx, val);
				} else if (typeof val === "number") {
					if (Number.isInteger(val) && val >= -9007199254740991 && val <= 9007199254740991) {
						rc = exp.kw_bind_int64(stmt, idx, BigInt(val));
					} else {
						rc = exp.kw_bind_double(stmt, idx, val);
					}
				} else if (typeof val === "boolean") {
					rc = exp.kw_bind_int64(stmt, idx, val ? 1n : 0n);
				} else if (typeof val === "string") {
					const s = allocStr(val);
					rc = exp.kw_bind_text(stmt, idx, s.ptr, s.len);
					exp.kw_free(s.ptr);
				} else if (ArrayBuffer.isView(val)) {
					const bytes = new Uint8Array(val.buffer, val.byteOffset, val.byteLength);
					const ptr = exp.kw_alloc(Math.max(1, bytes.length));
					if (bytes.length) u8().set(bytes, ptr);
					rc = exp.kw_bind_blob(stmt, idx, ptr, bytes.length);
					exp.kw_free(ptr);
				} else {
					const s = allocStr(String(val));
					rc = exp.kw_bind_text(stmt, idx, s.ptr, s.len);
					exp.kw_free(s.ptr);
				}
				if (rc !== SQLITE_OK) throwSqliteErr(rc);
			};

			const bindParams = (stmt: number, params: unknown[]): void => {
				exp.kw_reset(stmt);
				exp.kw_clear_bindings(stmt);
				if (params.length === 0) return;

				let posIdx = 1;
				for (let p = 0; p < params.length; p++) {
					const arg = params[p];
					if (
						p === 0 &&
						arg !== null &&
						typeof arg === "object" &&
						!Array.isArray(arg) &&
						!ArrayBuffer.isView(arg)
					) {
						// Named parameters object: { name: val } or { ":name": val }
						for (const [k, v] of Object.entries(arg as Record<string, unknown>)) {
							const candidates = k.startsWith(":") || k.startsWith("@") || k.startsWith("$")
								? [k]
								: [`:${k}`, `@${k}`, `$${k}`, k];
							for (const cand of candidates) {
								const s = allocStr(cand);
								const idx = exp.kw_bind_param_index(stmt, s.ptr);
								exp.kw_free(s.ptr);
								if (idx > 0) {
									bindValue(stmt, idx, v);
									break;
								}
							}
						}
					} else {
						bindValue(stmt, posIdx++, arg);
					}
				}
			};

			const readRow = (stmt: number, readBigInts: boolean, returnArrays: boolean): Record<string, unknown> | unknown[] => {
				const count = exp.kw_column_count(stmt);
				const arr: unknown[] | null = returnArrays ? new Array(count) : null;
				const row: Record<string, unknown> = returnArrays ? (null as unknown as Record<string, unknown>) : Object.create(null);
				for (let i = 0; i < count; i++) {
					const typ = exp.kw_column_type(stmt, i);
					let val: unknown;
					if (typ === SQLITE_NULL) {
						val = null;
					} else if (typ === SQLITE_INTEGER) {
						const v = exp.kw_column_int64(stmt, i);
						val = readBigInts ? v : Number(v);
					} else if (typ === SQLITE_FLOAT) {
						val = exp.kw_column_double(stmt, i);
					} else if (typ === SQLITE_TEXT) {
						const ptr = exp.kw_column_text(stmt, i);
						const n = exp.kw_column_bytes(stmt, i);
						val = n > 0 ? utf8Dec.decode(u8().subarray(ptr, ptr + n)) : "";
					} else if (typ === SQLITE_BLOB) {
						const ptr = exp.kw_column_blob(stmt, i);
						const n = exp.kw_column_bytes(stmt, i);
						const copy = ShimBuffer.alloc(n);
						if (n > 0) copy.set(u8().subarray(ptr, ptr + n));
						val = copy;
					} else {
						val = null;
					}
					if (arr) {
						arr[i] = val;
					} else {
						const colName = readCStr(exp.kw_column_name(stmt, i));
						row[colName] = val;
					}
				}
				return arr ?? row;
			};

			return {
				inTransaction(): boolean {
					return exp.kw_get_autocommit(db) === 0;
				},
				totalChanges(): number {
					return exp.kw_total_changes(db);
				},
				loadBytes(bytes: Uint8Array): void {
					for (const stmt of openStmts) exp.kw_finalize(stmt);
					openStmts.clear();
					// Close and reopen the SQLite connection before deserializing so
					// SQLite's schema/vtab caches (e.g. json_each) never hold dangling
					// pointers to the previous in-memory database image.
					if (db) exp.kw_close(db);
					db = exp.kw_open();
					if (!db) throw new Error("sqlite3_open failed");
					if (bytes.length === 0) return;
					const ptr = exp.kw_alloc(bytes.length);
					if (!ptr) throw new Error("sqlite3.wasm out of memory");
					u8().set(bytes, ptr);
					const rc = exp.kw_load_bytes(db, ptr, bytes.length);
					exp.kw_free(ptr);
					if (rc !== SQLITE_OK) throwSqliteErr(rc);
				},
				exec(sql: string): void {
					const s = allocStr(sql);
					const rc = exp.kw_exec(db, s.ptr);
					exp.kw_free(s.ptr);
					if (rc !== SQLITE_OK) throwSqliteErr(rc);
				},
				prepare(sql: string): SqliteWasmStmtHandle {
					const s = allocStr(sql);
					const outPtr = exp.kw_alloc(4);
					dv().setUint32(outPtr, 0, true);
					const rc = exp.kw_prepare(db, s.ptr, s.len, outPtr);
					const stmt = dv().getUint32(outPtr, true);
					exp.kw_free(outPtr);
					exp.kw_free(s.ptr);
					if (rc !== SQLITE_OK || !stmt) throwSqliteErr(rc);
					openStmts.add(stmt);

					let readBigInts = false;
					let returnArrays = false;
					const handle: SqliteWasmStmtHandle = {
						setReadBigInts(enable: boolean) { readBigInts = enable; },
						setReturnArrays(enable: boolean) { returnArrays = enable; },
						expandedSQL() {
							const p = exp.kw_expanded_sql(stmt);
							if (!p) return sql;
							const str = readCStr(p);
							exp.kw_sqlite_free(p);
							return str;
						},
						readonly() { return exp.kw_stmt_readonly(stmt) !== 0; },
						run(...params: unknown[]) {
							bindParams(stmt, params);
							try {
								let rcStep = exp.kw_step(stmt);
								while (rcStep === SQLITE_ROW) rcStep = exp.kw_step(stmt);
								if (rcStep !== SQLITE_DONE) throwSqliteErr(rcStep);
								const changes = exp.kw_changes(db);
								const lastRowId = exp.kw_last_insert_rowid(db);
								return {
									changes: readBigInts ? BigInt(changes) : changes,
									lastInsertRowid: readBigInts ? lastRowId : Number(lastRowId),
								};
							} finally {
								exp.kw_reset(stmt);
							}
						},
						get(...params: unknown[]) {
							bindParams(stmt, params);
							try {
								const rcStep = exp.kw_step(stmt);
								if (rcStep === SQLITE_ROW) return readRow(stmt, readBigInts, returnArrays);
								if (rcStep === SQLITE_DONE) return undefined;
								throwSqliteErr(rcStep);
							} finally {
								exp.kw_reset(stmt);
							}
						},
						all(...params: unknown[]) {
							bindParams(stmt, params);
							const rows: Array<Record<string, unknown> | unknown[]> = [];
							try {
								for (;;) {
									const rcStep = exp.kw_step(stmt);
									if (rcStep === SQLITE_ROW) rows.push(readRow(stmt, readBigInts, returnArrays));
									else if (rcStep === SQLITE_DONE) break;
									else throwSqliteErr(rcStep);
								}
								return rows;
							} finally {
								exp.kw_reset(stmt);
							}
						},
						columns() {
							const count = exp.kw_column_count(stmt);
							const out = [];
							for (let i = 0; i < count; i++) {
								out.push({
									name: readCStr(exp.kw_column_name(stmt, i)),
									column: null,
									table: null,
									database: null,
									type: null,
								});
							}
							return out;
						},
					};
					return handle;
				},
				exportBytes(): Uint8Array {
					const lenPtr = exp.kw_alloc(4);
					dv().setUint32(lenPtr, 0, true);
					const ptr = exp.kw_save_bytes(db, lenPtr);
					const len = dv().getUint32(lenPtr, true);
					exp.kw_free(lenPtr);
					if (!ptr || len === 0) return new Uint8Array(0);
					const out = new Uint8Array(len);
					out.set(u8().subarray(ptr, ptr + len));
					exp.kw_sqlite_free(ptr);
					return out;
				},
				close(): void {
					for (const stmt of openStmts) exp.kw_finalize(stmt);
					openStmts.clear();
					exp.kw_close(db);
				},
			};
		},
	};
}
