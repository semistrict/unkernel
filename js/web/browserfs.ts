// SPDX-License-Identifier: MIT
// Copyright (C) 2026 rekernel contributors
// Browser File System Access API (`FileSystemDirectoryHandle`) adapter for
// unkernel's 9P2000.L host-mount interface (`vm.mount("/mnt/host", browserDirFs(handle))`).
//
// Lets users open a real local host directory via `window.showDirectoryPicker()`
// and mount it live read-write into the pure-wasm64 Linux 7.3 VFS over 9P/AF_VSOCK.

import { FS_DEFAULT_OWNER, FsError, type Fs, type FsAttr, type FsDirEntry, type FsFile, type FsOpenFlags, type FsSetAttr, type FsStatFs } from "../core/fs.ts";

export interface BrowserDirFsOptions {
	/** Force read-only mode even if the handle has readwrite permission. */
	readOnly?: boolean;
	/** File uid/gid reported to the guest (default FS_DEFAULT_OWNER = 1000). */
	uid?: number;
	gid?: number;
}

interface ExtFileSystemFileHandle extends FileSystemFileHandle {
	move?(parentOrName: FileSystemDirectoryHandle | string, newName?: string): Promise<void>;
}

interface ExtFileSystemDirectoryHandle extends FileSystemDirectoryHandle {
	entries(): AsyncIterableIterator<[string, FileSystemHandle]>;
	queryPermission?(desc: { mode?: "read" | "readwrite" }): Promise<PermissionState>;
	requestPermission?(desc: { mode?: "read" | "readwrite" }): Promise<PermissionState>;
	move?(parentOrName: FileSystemDirectoryHandle | string, newName?: string): Promise<void>;
}

function splitPath(path: string): string[] {
	return path.split("/").filter(Boolean);
}

function mapDomError(e: unknown, fallback = "EIO"): FsError {
	if (e instanceof FsError) return e;
	const name = (e as { name?: string })?.name ?? "";
	const msg = (e as { message?: string })?.message ?? String(e);
	if (name === "NotFoundError") return new FsError("ENOENT", msg);
	if (name === "TypeMismatchError") return new FsError("EISDIR", msg);
	if (name === "NotAllowedError" || name === "SecurityError") return new FsError("EACCES", msg);
	if (name === "InvalidModificationError") return new FsError("ENOTEMPTY", msg);
	if (name === "NoModificationAllowedError") return new FsError("EBUSY", msg);
	if (name === "QuotaExceededError") return new FsError("ENOSPC", msg);
	return new FsError(fallback, msg);
}

/** True if the browser supports the File System Access directory picker (`showDirectoryPicker`). */
export function hostDirectoryPickerAvailable(): boolean {
	return typeof (globalThis as { showDirectoryPicker?: unknown }).showDirectoryPicker === "function";
}

/**
 * Prompt the user to choose a local host directory via the browser's native
 * File System Access picker (`window.showDirectoryPicker`).
 */
export async function pickHostDirectory(opts: {
	id?: string;
	mode?: "read" | "readwrite";
	startIn?: "desktop" | "documents" | "downloads" | "music" | "pictures" | "videos" | FileSystemHandle;
} = {}): Promise<FileSystemDirectoryHandle> {
	const picker = (globalThis as unknown as {
		showDirectoryPicker?: (options?: Record<string, unknown>) => Promise<FileSystemDirectoryHandle>;
	}).showDirectoryPicker;
	if (!picker) {
		throw new FsError("ENOTSUP", "window.showDirectoryPicker() is not supported in this browser");
	}
	return picker({
		mode: opts.mode ?? "readwrite",
		...(opts.id ? { id: opts.id } : {}),
		...(opts.startIn ? { startIn: opts.startIn } : {}),
	});
}

class BrowserFsFile implements FsFile {
	readonly #handle: ExtFileSystemFileHandle;
	readonly #writableAllowed: boolean;
	readonly #uid: number;
	readonly #gid: number;
	#writer: FileSystemWritableFileStream | null = null;
	#writeChain: Promise<void> = Promise.resolve();
	#dirty = false;
	#sizeHint: number | null = null;
	#mtimeHint: number | null = null;
	#closed = false;
	readonly #onClose?: () => void;

	constructor(handle: ExtFileSystemFileHandle, writableAllowed: boolean, uid: number, gid: number, onClose?: () => void) {
		this.#handle = handle;
		this.#writableAllowed = writableAllowed;
		this.#uid = uid;
		this.#gid = gid;
		this.#onClose = onClose;
	}

	async flush(): Promise<void> {
		if (this.#dirty || this.#writer) await this.#flushWriter();
	}

	async #ensureWriter(): Promise<FileSystemWritableFileStream> {
		if (!this.#writableAllowed) throw new FsError("EROFS");
		if (this.#closed) throw new FsError("EBADF");
		if (!this.#writer) {
			try {
				this.#writer = await this.#handle.createWritable({ keepExistingData: true });
			} catch (e) {
				throw mapDomError(e);
			}
		}
		return this.#writer;
	}

	async #flushWriter(): Promise<void> {
		await this.#writeChain;
		if (this.#writer) {
			const w = this.#writer;
			this.#writer = null;
			this.#dirty = false;
			try {
				await w.close();
			} catch (e) {
				throw mapDomError(e);
			}
		}
	}

	async read(offset: number, length: number): Promise<Uint8Array> {
		if (this.#closed) throw new FsError("EBADF");
		// Flush pending writes so guest reads immediately observe what was written.
		if (this.#dirty) await this.#flushWriter();
		try {
			const f = await this.#handle.getFile();
			this.#sizeHint = f.size;
			this.#mtimeHint = f.lastModified;
			if (offset >= f.size || length <= 0) return new Uint8Array(0);
			const end = Math.min(f.size, offset + length);
			const buf = await f.slice(offset, end).arrayBuffer();
			return new Uint8Array(buf);
		} catch (e) {
			throw mapDomError(e);
		}
	}

	async write(offset: number, data: Uint8Array): Promise<number> {
		if (!this.#writableAllowed) throw new FsError("EROFS");
		if (this.#closed) throw new FsError("EBADF");
		const copy = data.slice();
		const run = this.#writeChain.then(async () => {
			const w = await this.#ensureWriter();
			await w.write({ type: "write", position: offset, data: copy });
			this.#dirty = true;
			const end = offset + copy.byteLength;
			if (this.#sizeHint === null || end > this.#sizeHint) this.#sizeHint = end;
			this.#mtimeHint = Date.now();
		});
		this.#writeChain = run.catch(() => {});
		try {
			await run;
			return copy.byteLength;
		} catch (e) {
			throw mapDomError(e);
		}
	}

	async getattr(): Promise<FsAttr> {
		if (this.#dirty) await this.#flushWriter();
		try {
			const f = await this.#handle.getFile();
			this.#sizeHint = f.size;
			this.#mtimeHint = f.lastModified;
			return {
				type: "file",
				mode: this.#writableAllowed ? 0o644 : 0o444,
				size: f.size,
				uid: this.#uid,
				gid: this.#gid,
				mtimeMs: f.lastModified,
				atimeMs: f.lastModified,
				ctimeMs: f.lastModified,
			};
		} catch (e) {
			throw mapDomError(e);
		}
	}

	async setattr(attr: FsSetAttr): Promise<void> {
		if (attr.size !== undefined) {
			if (!this.#writableAllowed) throw new FsError("EROFS");
			const newSize = attr.size;
			const run = this.#writeChain.then(async () => {
				const w = await this.#ensureWriter();
				await w.truncate(newSize);
				this.#dirty = true;
				this.#sizeHint = newSize;
				this.#mtimeHint = Date.now();
			});
			this.#writeChain = run.catch(() => {});
			try {
				await run;
			} catch (e) {
				throw mapDomError(e);
			}
		}
	}

	async fsync(): Promise<void> {
		await this.#flushWriter();
	}

	async close(): Promise<void> {
		if (this.#closed) return;
		this.#closed = true;
		try {
			await this.#flushWriter();
		} finally {
			this.#onClose?.();
		}
	}
}

/**
 * Wrap a browser `FileSystemDirectoryHandle` (from `window.showDirectoryPicker()`)
 * as an unkernel `Fs` suitable for `vm.mount("/mnt/host", browserDirFs(handle))`.
 */
export function browserDirFs(rootHandle: FileSystemDirectoryHandle, opts: BrowserDirFsOptions = {}): Fs {
	const root = rootHandle as ExtFileSystemDirectoryHandle;
	const readOnly = !!opts.readOnly;
	const uid = opts.uid ?? FS_DEFAULT_OWNER;
	const gid = opts.gid ?? FS_DEFAULT_OWNER;
	const activeFiles = new Map<string, Set<BrowserFsFile>>();

	function normPath(path: string): string {
		return "/" + splitPath(path).join("/");
	}

	function trackFile(path: string, handle: ExtFileSystemFileHandle, writable: boolean): BrowserFsFile {
		const key = normPath(path);
		let set = activeFiles.get(key);
		if (!set) {
			set = new Set();
			activeFiles.set(key, set);
		}
		const bf = new BrowserFsFile(handle, writable, uid, gid, () => {
			set!.delete(bf);
			if (set!.size === 0) activeFiles.delete(key);
		});
		set.add(bf);
		return bf;
	}

	async function flushPath(path: string): Promise<void> {
		const set = activeFiles.get(normPath(path));
		if (!set || set.size === 0) return;
		for (const f of [...set]) {
			await f.flush();
		}
	}

	async function resolveParent(parts: string[]): Promise<{ parent: ExtFileSystemDirectoryHandle; name: string }> {
		if (parts.length === 0) throw new FsError("EINVAL", "root has no parent");
		let dir = root;
		for (let i = 0; i < parts.length - 1; i++) {
			try {
				dir = (await dir.getDirectoryHandle(parts[i]!)) as ExtFileSystemDirectoryHandle;
			} catch (e) {
				const err = mapDomError(e);
				if (err.code === "EISDIR") throw new FsError("ENOTDIR");
				throw err;
			}
		}
		return { parent: dir, name: parts[parts.length - 1]! };
	}

	async function resolveEntry(path: string): Promise<{ kind: "dir"; handle: ExtFileSystemDirectoryHandle } | { kind: "file"; handle: ExtFileSystemFileHandle }> {
		const parts = splitPath(path);
		if (parts.length === 0) return { kind: "dir", handle: root };
		const { parent, name } = await resolveParent(parts);
		try {
			const fh = (await parent.getFileHandle(name)) as ExtFileSystemFileHandle;
			return { kind: "file", handle: fh };
		} catch (e) {
			const domName = (e as { name?: string })?.name;
			if (domName === "TypeMismatchError") {
				try {
					const dh = (await parent.getDirectoryHandle(name)) as ExtFileSystemDirectoryHandle;
					return { kind: "dir", handle: dh };
				} catch (e2) {
					throw mapDomError(e2);
				}
			}
			if (domName === "NotFoundError") throw new FsError("ENOENT");
			throw mapDomError(e);
		}
	}

	async function copyDirRecursive(src: ExtFileSystemDirectoryHandle, dstParent: ExtFileSystemDirectoryHandle, dstName: string): Promise<void> {
		const dst = (await dstParent.getDirectoryHandle(dstName, { create: true })) as ExtFileSystemDirectoryHandle;
		for await (const [name, child] of src.entries()) {
			if (child.kind === "directory") {
				await copyDirRecursive(child as ExtFileSystemDirectoryHandle, dst, name);
			} else {
				const file = await (child as FileSystemFileHandle).getFile();
				const dstFile = await dst.getFileHandle(name, { create: true });
				const w = await dstFile.createWritable();
				await w.write(await file.arrayBuffer());
				await w.close();
			}
		}
	}

	return {
		async getattr(path: string): Promise<FsAttr> {
			await flushPath(path);
			const entry = await resolveEntry(path);
			if (entry.kind === "dir") {
				const now = Date.now();
				return {
					type: "dir",
					mode: readOnly ? 0o555 : 0o755,
					size: 4096,
					uid,
					gid,
					nlink: 2,
					mtimeMs: now,
					atimeMs: now,
					ctimeMs: now,
				};
			}
			try {
				const f = await entry.handle.getFile();
				return {
					type: "file",
					mode: readOnly ? 0o444 : 0o644,
					size: f.size,
					uid,
					gid,
					nlink: 1,
					mtimeMs: f.lastModified,
					atimeMs: f.lastModified,
					ctimeMs: f.lastModified,
				};
			} catch (e) {
				throw mapDomError(e);
			}
		},

		async readdir(path: string): Promise<FsDirEntry[]> {
			const entry = await resolveEntry(path);
			if (entry.kind !== "dir") throw new FsError("ENOTDIR");
			const out: FsDirEntry[] = [];
			try {
				for await (const [name, child] of entry.handle.entries()) {
					out.push({ name, type: child.kind === "directory" ? "dir" : "file" });
				}
			} catch (e) {
				throw mapDomError(e);
			}
			return out;
		},

		async open(path: string, flags: FsOpenFlags): Promise<FsFile> {
			if ((flags.write || flags.truncate || flags.append) && readOnly) {
				throw new FsError("EROFS");
			}
			await flushPath(path);
			const entry = await resolveEntry(path);
			if (entry.kind !== "file") throw new FsError("EISDIR");
			const file = trackFile(path, entry.handle, !readOnly && (flags.write || flags.truncate || flags.append));
			if (flags.truncate) {
				await file.setattr({ size: 0 });
				await file.fsync();
			}
			return file;
		},

		async create(path: string, _mode: number): Promise<FsFile> {
			if (readOnly) throw new FsError("EROFS");
			await flushPath(path);
			const parts = splitPath(path);
			const { parent, name } = await resolveParent(parts);
			// Fail with EEXIST if already present
			let exists = false;
			try {
				await parent.getFileHandle(name);
				exists = true;
			} catch (e) {
				if ((e as { name?: string })?.name === "TypeMismatchError") exists = true;
			}
			if (exists) throw new FsError("EEXIST");
			try {
				const fh = (await parent.getFileHandle(name, { create: true })) as ExtFileSystemFileHandle;
				return trackFile(path, fh, true);
			} catch (e) {
				throw mapDomError(e);
			}
		},

		async mkdir(path: string, _mode: number): Promise<void> {
			if (readOnly) throw new FsError("EROFS");
			const parts = splitPath(path);
			const { parent, name } = await resolveParent(parts);
			let exists = false;
			try {
				await parent.getDirectoryHandle(name);
				exists = true;
			} catch (e) {
				if ((e as { name?: string })?.name === "TypeMismatchError") exists = true;
			}
			if (exists) throw new FsError("EEXIST");
			try {
				await parent.getDirectoryHandle(name, { create: true });
			} catch (e) {
				throw mapDomError(e);
			}
		},

		async remove(path: string, dir: boolean): Promise<void> {
			if (readOnly) throw new FsError("EROFS");
			const parts = splitPath(path);
			if (parts.length === 0) throw new FsError("EBUSY");
			const { parent, name } = await resolveParent(parts);
			const entry = await resolveEntry(path);
			if (dir) {
				if (entry.kind !== "dir") throw new FsError("ENOTDIR");
				for await (const _ of entry.handle.entries()) {
					throw new FsError("ENOTEMPTY");
				}
			} else if (entry.kind === "dir") {
				throw new FsError("EISDIR");
			}
			try {
				await parent.removeEntry(name, { recursive: false });
			} catch (e) {
				throw mapDomError(e);
			}
		},

		async rename(from: string, to: string): Promise<void> {
			if (readOnly) throw new FsError("EROFS");
			if (from === to) return;
			const srcEntry = await resolveEntry(from);
			const fromParts = splitPath(from);
			const toParts = splitPath(to);
			const { parent: fromParent, name: fromName } = await resolveParent(fromParts);
			const { parent: toParent, name: toName } = await resolveParent(toParts);
			if (srcEntry.kind === "file") {
				if (typeof srcEntry.handle.move === "function") {
					try {
						await srcEntry.handle.move(toParent, toName);
						return;
					} catch {
						// Fall through to copy + remove
					}
				}
				const file = await srcEntry.handle.getFile();
				const dst = await toParent.getFileHandle(toName, { create: true });
				const w = await dst.createWritable();
				await w.write(await file.arrayBuffer());
				await w.close();
				await fromParent.removeEntry(fromName);
			} else {
				await copyDirRecursive(srcEntry.handle, toParent, toName);
				await fromParent.removeEntry(fromName, { recursive: true });
			}
		},

		async setattr(path: string, attr: FsSetAttr): Promise<void> {
			if (attr.size !== undefined) {
				if (readOnly) throw new FsError("EROFS");
				const entry = await resolveEntry(path);
				if (entry.kind !== "file") throw new FsError("EISDIR");
				const f = new BrowserFsFile(entry.handle, true, uid, gid);
				try {
					await f.setattr({ size: attr.size });
					await f.fsync();
				} finally {
					await f.close();
				}
			}
		},

		async statfs(): Promise<FsStatFs> {
			return {
				bsize: 4096,
				blocks: 16 * 1024 * 1024,
				bfree: 8 * 1024 * 1024,
				bavail: 8 * 1024 * 1024,
				files: 1_000_000,
				ffree: 900_000,
				namelen: 255,
			};
		},
	};
}
