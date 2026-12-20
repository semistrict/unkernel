// SPDX-License-Identifier: MIT
// Copyright (C) 2026 rekernel contributors
// Minimal C ABI bridge for compiling SQLite 3 amalgamation to universal
// wasm32-wasi reactor module (`sqlite3.wasm`) for `node:sqlite` in browser
// Web Workers and Node worker_threads.

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "sqlite3.h"

#define EXPORT(name) __attribute__((export_name(#name)))

EXPORT(kw_alloc) void *kw_alloc(uint32_t n) { return malloc(n); }
EXPORT(kw_free) void kw_free(void *p) { free(p); }
EXPORT(kw_sqlite_free) void kw_sqlite_free(void *p) { sqlite3_free(p); }

EXPORT(kw_open) sqlite3 *kw_open(void) {
	sqlite3 *db = NULL;
	if (sqlite3_open_v2(":memory:", &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, NULL) != SQLITE_OK) {
		if (db) sqlite3_close(db);
		return NULL;
	}
	return db;
}

EXPORT(kw_load_bytes) int kw_load_bytes(sqlite3 *db, const uint8_t *src, uint32_t len) {
	if (!db || !src || len == 0) return SQLITE_OK;
	unsigned char *buf = sqlite3_malloc64((sqlite3_uint64)len);
	if (!buf) return SQLITE_NOMEM;
	memcpy(buf, src, len);
	return sqlite3_deserialize(
		db, "main", buf, (sqlite3_int64)len, (sqlite3_int64)len,
		SQLITE_DESERIALIZE_FREEONCLOSE | SQLITE_DESERIALIZE_RESIZEABLE
	);
}

EXPORT(kw_save_bytes) uint8_t *kw_save_bytes(sqlite3 *db, uint32_t *out_len) {
	sqlite3_int64 sz = 0;
	unsigned char *p = sqlite3_serialize(db, "main", &sz, 0);
	if (out_len) *out_len = (p && sz > 0) ? (uint32_t)sz : 0;
	return (uint8_t *)p;
}

EXPORT(kw_close) int kw_close(sqlite3 *db) { return db ? sqlite3_close_v2(db) : SQLITE_OK; }
EXPORT(kw_exec) int kw_exec(sqlite3 *db, const char *sql) { return sqlite3_exec(db, sql, NULL, NULL, NULL); }
EXPORT(kw_errmsg) const char *kw_errmsg(sqlite3 *db) { return db ? sqlite3_errmsg(db) : ""; }
EXPORT(kw_changes) int kw_changes(sqlite3 *db) { return db ? sqlite3_changes(db) : 0; }
EXPORT(kw_last_insert_rowid) int64_t kw_last_insert_rowid(sqlite3 *db) { return db ? sqlite3_last_insert_rowid(db) : 0; }

EXPORT(kw_prepare) int kw_prepare(sqlite3 *db, const char *sql, int len, sqlite3_stmt **out_stmt) {
	return sqlite3_prepare_v2(db, sql, len, out_stmt, NULL);
}
EXPORT(kw_finalize) int kw_finalize(sqlite3_stmt *stmt) { return sqlite3_finalize(stmt); }
EXPORT(kw_reset) int kw_reset(sqlite3_stmt *stmt) { return sqlite3_reset(stmt); }
EXPORT(kw_clear_bindings) int kw_clear_bindings(sqlite3_stmt *stmt) { return sqlite3_clear_bindings(stmt); }
EXPORT(kw_bind_param_count) int kw_bind_param_count(sqlite3_stmt *stmt) { return sqlite3_bind_parameter_count(stmt); }
EXPORT(kw_bind_param_index) int kw_bind_param_index(sqlite3_stmt *stmt, const char *name) { return sqlite3_bind_parameter_index(stmt, name); }
EXPORT(kw_bind_null) int kw_bind_null(sqlite3_stmt *stmt, int idx) { return sqlite3_bind_null(stmt, idx); }
EXPORT(kw_bind_int64) int kw_bind_int64(sqlite3_stmt *stmt, int idx, int64_t v) { return sqlite3_bind_int64(stmt, idx, v); }
EXPORT(kw_bind_double) int kw_bind_double(sqlite3_stmt *stmt, int idx, double v) { return sqlite3_bind_double(stmt, idx, v); }
EXPORT(kw_bind_text) int kw_bind_text(sqlite3_stmt *stmt, int idx, const char *s, int len) {
	return sqlite3_bind_text(stmt, idx, s, len, SQLITE_TRANSIENT);
}
EXPORT(kw_bind_blob) int kw_bind_blob(sqlite3_stmt *stmt, int idx, const void *b, int len) {
	return sqlite3_bind_blob(stmt, idx, b, len, SQLITE_TRANSIENT);
}
EXPORT(kw_step) int kw_step(sqlite3_stmt *stmt) { return sqlite3_step(stmt); }
EXPORT(kw_column_count) int kw_column_count(sqlite3_stmt *stmt) { return sqlite3_column_count(stmt); }
EXPORT(kw_column_name) const char *kw_column_name(sqlite3_stmt *stmt, int i) { return sqlite3_column_name(stmt, i); }
EXPORT(kw_column_type) int kw_column_type(sqlite3_stmt *stmt, int i) { return sqlite3_column_type(stmt, i); }
EXPORT(kw_column_int64) int64_t kw_column_int64(sqlite3_stmt *stmt, int i) { return sqlite3_column_int64(stmt, i); }
EXPORT(kw_column_double) double kw_column_double(sqlite3_stmt *stmt, int i) { return sqlite3_column_double(stmt, i); }
EXPORT(kw_column_text) const unsigned char *kw_column_text(sqlite3_stmt *stmt, int i) { return sqlite3_column_text(stmt, i); }
EXPORT(kw_column_blob) const void *kw_column_blob(sqlite3_stmt *stmt, int i) { return sqlite3_column_blob(stmt, i); }
EXPORT(kw_column_bytes) int kw_column_bytes(sqlite3_stmt *stmt, int i) { return sqlite3_column_bytes(stmt, i); }
EXPORT(kw_expanded_sql) char *kw_expanded_sql(sqlite3_stmt *stmt) { return sqlite3_expanded_sql(stmt); }
EXPORT(kw_stmt_readonly) int kw_stmt_readonly(sqlite3_stmt *stmt) { return sqlite3_stmt_readonly(stmt); }
EXPORT(kw_get_autocommit) int kw_get_autocommit(sqlite3 *db) { return db ? sqlite3_get_autocommit(db) : 1; }
EXPORT(kw_total_changes) int kw_total_changes(sqlite3 *db) { return db ? sqlite3_total_changes(db) : 0; }
