/**
 * High-level client for reading, decrypting, and navigating Saber notes
 * stored on a Nextcloud server.
 *
 * Saber's `.sbe` files are encrypted with a key derived from the xSaber encryption password
 * alone (`lib/crypto.ts`), so a note does not need `Saber/config.sbc` to be readable. The `.sbc`
 * only carries the IV (and, for diagnostics, the stored key): when it is missing or unreadable
 * the client falls back to the IV xSaber writes its own files with (`xsbIv` in `lib/crypto.ts`),
 * which is what the app has always written its files with. A note encrypted with a random IV is
 * the one case that cannot be recovered, and that is reported per file — never as
 * "config.sbc could not be downloaded".
 */
import {
	decryptConfig,
	decryptFileBytes,
	decryptPathHex,
	derivePasswordKey,
	SABER_FALLBACK_IV,
	SaberCryptoError,
	type SaberKeyMaterial,
} from '../crypto';
import { WebDavClient, type DavCredential, type DavEntry } from '../webdav';
import {
	allPages,
	extractLinkedReferences,
	parseNote,
	type LinkedReference,
	type SaberNote,
} from './note';
import type { AssetMap } from './render';

/** File name of Saber's sync settings, looked up in the Nextcloud files; it has no fixed folder. */
export const SABER_CONFIG_FILE = 'config.sbc';

export interface RemoteNoteIndexEntry {
	/** Extension-less local path, e.g. `/School/Math` or `/Note`. */
	notePath: string;
	/** Full local path with extension, e.g. `/School/Math.sbn2`. */
	localPath: string;
	/** Folder path, e.g. `/School` or `/`. */
	folder: string;
	/** File name without extension, e.g. `Math`. */
	name: string;
	/** `.sbn2` or `.sbn`. */
	extension: '.sbn2' | '.sbn';
	/** Remote WebDAV path, e.g. `Notes/<hex>.sbe`. */
	remotePath: string;
	size?: number;
	lastModified?: Date;
	/** Sidecar asset files keyed by integer index (`<localPath>.0`, etc.). */
	assetRemotePaths: Map<number, { localPath: string; remotePath: string }>;
	/** Optional external PDF path (`<localPath>.pdf`). */
	externalPdfRemotePath?: { localPath: string; remotePath: string };
}

export interface RemoteIndex {
	notes: RemoteNoteIndexEntry[];
	/** Map from local path (e.g. `/School/Math.sbn2.pdf`) -> DavEntry. */
	allFilesByLocalPath: Map<string, DavEntry>;
	/** Sorted unique folder paths (always includes `/`). */
	folders: string[];
}

export interface LoadedNote {
	entry: RemoteNoteIndexEntry;
	note: SaberNote;
	assets: AssetMap;
	externalPdfs: Map<string, Buffer>;
}

export interface RawLinkedAsset {
	displayName: string;
	mime: string;
	extension: string;
	data: Buffer;
}

export interface ResolvedLinkedItem {
	ref: LinkedReference;
	linkedFrom: string;
	/** Present when `ref.kind === 'noteLink'` and the target note exists. */
	loadedNote?: LoadedNote;
	/** Raw underlying file(s) extracted from a linked note or external PDF. */
	rawFiles: RawLinkedAsset[];
}

export interface ListNotesOptions {
	folderPath?: string;
	recursive?: boolean;
	includeArchived?: boolean;
	includeLinked?: boolean;
}

function normalizeLocalPath(p: string): string {
	const cleaned = '/' + p.replace(/\\/g, '/').replace(/^\/+/, '').replace(/\/+$/, '');
	return cleaned === '' ? '/' : cleaned;
}

export function normalizeFolderPath(folder: string | undefined): string {
	if (!folder || folder.trim() === '' || folder.trim() === '/') return '/';
	return normalizeLocalPath(folder.trim());
}

function parentFolderOf(localPath: string): string {
	const norm = normalizeLocalPath(localPath);
	const idx = norm.lastIndexOf('/');
	if (idx <= 0) return '/';
	return norm.slice(0, idx);
}

function hasPathSegment(localPath: string, segmentName: string): boolean {
	return localPath.split('/').some((seg) => seg === segmentName);
}

function mimeForFilename(name: string): { mime: string; extension: string } {
	const lower = name.toLowerCase();
	if (lower.endsWith('.pdf')) return { mime: 'application/pdf', extension: 'pdf' };
	if (lower.endsWith('.png')) return { mime: 'image/png', extension: 'png' };
	if (lower.endsWith('.jpg') || lower.endsWith('.jpeg')) {
		return { mime: 'image/jpeg', extension: 'jpg' };
	}
	if (lower.endsWith('.svg')) return { mime: 'image/svg+xml', extension: 'svg' };
	if (lower.endsWith('.webp')) return { mime: 'image/webp', extension: 'webp' };
	if (lower.endsWith('.gif')) return { mime: 'image/gif', extension: 'gif' };
	return { mime: 'application/octet-stream', extension: 'bin' };
}

export class SaberClient {
	public readonly dav: WebDavClient;
	private keyMaterial: SaberKeyMaterial | null = null;
	private cachedIndex: RemoteIndex | null = null;

	constructor(
		davCred: DavCredential,
		private readonly encryptionPassword: string,
	) {
		this.dav = new WebDavClient(davCred);
	}

	/**
	 * Derive the key material for this server.
	 *
	 * `config.sbc` is only read for its IV (and, for diagnostics, its stored key). A missing
	 * or unreadable `.sbc` is not fatal: the notes are still readable because they were encrypted
	 * with `passwordKey` (SHA-256 of the encryption password and Saber's salt) plus the IV, and
	 * xSaber writes its own files with the all-zero IV. Only a wrong password, or a file that
	 * carries a random IV, makes a note unreadable — and that is reported per file.
	 */
	async authenticate(): Promise<SaberKeyMaterial> {
		if (this.keyMaterial) return this.keyMaterial;

		const passwordKey = derivePasswordKey(this.encryptionPassword);

		let configBuf: Buffer | null = null;
		let configPath = SABER_CONFIG_FILE;
		try {
			configBuf = await this.dav.get(configPath);
		} catch {
			// The sync folder is freely chosen, so look for config.sbc anywhere in the user's files.
			try {
				const entries = await this.dav.listRecursive('');
				const found = entries.find(
					(entry) => !entry.isCollection && entry.name.toLowerCase() === SABER_CONFIG_FILE,
				);
				if (found) {
					configPath = found.path;
					configBuf = await this.dav.get(found.path);
				}
			} catch (err) {
				console.debug(
					`[xSaber] could not search Nextcloud for ${SABER_CONFIG_FILE} (${(err as Error).message}); falling back to the default IV.`,
				);
			}
			if (configBuf === null) {
				console.debug(
					`[xSaber] no ${SABER_CONFIG_FILE} found in Nextcloud; falling back to the default IV.`,
				);
			}
		}

		if (configBuf !== null && configBuf.length > 0) {
			try {
				const material = decryptConfig(configBuf.toString('utf8'), this.encryptionPassword);
				this.keyMaterial = { ...material, ivFallback: false };
				return this.keyMaterial;
			} catch (err) {
				// A `.sbc` that carries a password check and fails to decrypt means the encryption
				// password is wrong — that stays a hard error, every file is encrypted with it.
				if (err instanceof SaberCryptoError && err.code === 'SABER_WRONG_PASSWORD') throw err;
				// A config.sbc that cannot be parsed at all (truncated upload, unrelated file) is
				// not usable, but it is not proof about the password either: fall back and let the
				// first note say whether the password is right.
				console.debug(`[xSaber] ${configPath} is not usable (${(err as Error).message}); falling back to the default IV.`);
			}
		}

		// No usable `.sbc`: the key material is the password key plus the default IV. A wrong
		// password is caught lazily, on the first file the user opens — the folder listing alone
		// cannot tell a wrong password from a folder that holds no notes.

		this.keyMaterial = {
			passwordKey,
			iv: SABER_FALLBACK_IV,
			storedKey: null,
			config: null,
			ivFallback: true,
		};
		console.debug('[xSaber] SaberClient: no usable config.sbc; using the password key and the default IV.');
		return this.keyMaterial;
	}

	/** List and decrypt all remote `.sbe` file paths in the Nextcloud files. */
	async getIndex(forceRefresh = false): Promise<RemoteIndex> {
		if (this.cachedIndex && !forceRefresh) return this.cachedIndex;
		const km = await this.authenticate();

		const entries = await this.dav.listRecursive('');
		const allFilesByLocalPath = new Map<string, DavEntry>();
		const noteMap = new Map<string, RemoteNoteIndexEntry>();
		const sidecars: Array<{ localPath: string; entry: DavEntry }> = [];
		const folderSet = new Set<string>(['/']);
		// `.sbe` files that cannot be decrypted with any IV the client knows. They stay out of the
		// index and are reported by the loaders as individual failures.
		const undecryptable = new Set<string>();

		for (const entry of entries) {
			if (entry.isCollection) continue;
			if (!entry.name.endsWith('.sbe')) continue;
			// Saber represents remotely deleted files as 0-byte placeholders
			if (entry.size !== undefined && entry.size <= 0) continue;

			const hex = entry.name.slice(0, -4);
			let localPath: string;
			try {
				localPath = normalizeLocalPath(decryptPathHex(hex, km.passwordKey, km.iv));
			} catch {
				undecryptable.add(entry.path);
				continue;
			}

			allFilesByLocalPath.set(localPath, entry);

			const lower = localPath.toLowerCase();
			if (lower.endsWith('.sbn2') || lower.endsWith('.sbn')) {
				const ext: '.sbn2' | '.sbn' = lower.endsWith('.sbn2') ? '.sbn2' : '.sbn';
				const notePath = localPath.slice(0, -ext.length);
				const folder = parentFolderOf(localPath);
				const name = notePath.split('/').pop() ?? notePath;

				// Track folder hierarchy
				let cur = folder;
				while (cur && cur !== '/') {
					folderSet.add(cur);
					cur = parentFolderOf(cur);
				}

				// Prefer `.sbn2` over `.sbn` if both exist for the same base path
				const existing = noteMap.get(notePath);
				if (!existing || (existing.extension === '.sbn' && ext === '.sbn2')) {
					noteMap.set(notePath, {
						notePath,
						localPath,
						folder,
						name,
						extension: ext,
						remotePath: entry.path,
						size: entry.size,
						lastModified: entry.lastModified,
						assetRemotePaths: new Map(),
					});
				}
			} else {
				sidecars.push({ localPath, entry });
			}
		}

		// Attach sidecar assets (`<localPath>.0`, ...) and external PDFs (`<localPath>.pdf`)
		for (const { localPath, entry } of sidecars) {
			const assetMatch = /^(.+\.sbn2?)\.(\d+)$/i.exec(localPath);
			if (assetMatch) {
				const ownerLocal = assetMatch[1];
				const idx = Number(assetMatch[2]);
				const ownerBase = ownerLocal.replace(/\.sbn2?$/i, '');
				const noteEntry = noteMap.get(ownerBase);
				if (noteEntry && noteEntry.localPath.toLowerCase() === ownerLocal.toLowerCase()) {
					noteEntry.assetRemotePaths.set(idx, { localPath, remotePath: entry.path });
				}
				continue;
			}

			const pdfMatch = /^(.+\.sbn2?)\.pdf$/i.exec(localPath);
			if (pdfMatch) {
				const ownerLocal = pdfMatch[1];
				const ownerBase = ownerLocal.replace(/\.sbn2?$/i, '');
				const noteEntry = noteMap.get(ownerBase);
				if (noteEntry && noteEntry.localPath.toLowerCase() === ownerLocal.toLowerCase()) {
					noteEntry.externalPdfRemotePath = { localPath, remotePath: entry.path };
				}
			}
		}

		const notes = [...noteMap.values()].sort((a, b) => a.notePath.localeCompare(b.notePath));
		const folders = [...folderSet].sort((a, b) => a.localeCompare(b));

		this.cachedIndex = { notes, allFilesByLocalPath, folders };
		return this.cachedIndex;
	}

	/** List decrypted folders inside Saber. */
	async listFolders(options: { includeArchived?: boolean; includeLinked?: boolean } = {}): Promise<string[]> {
		const idx = await this.getIndex();
		return idx.folders.filter((folder) => {
			if (!options.includeArchived && hasPathSegment(folder, 'Archived')) return false;
			if (!options.includeLinked && hasPathSegment(folder, 'Linked')) return false;
			return true;
		});
	}

	/** List notes, optionally scoped to a folder and filtered for Archived/Linked folders. */
	async listNotes(options: ListNotesOptions = {}): Promise<RemoteNoteIndexEntry[]> {
		const idx = await this.getIndex();
		const targetFolder = normalizeFolderPath(options.folderPath);
		const recursive = options.recursive ?? true;

		return idx.notes.filter((note) => {
			// A folder the user picked explicitly (even an archived/linked one) always yields
			// its own notes; the Archived/Linked exclusion applies to subfolders below it.
			const relativeFolder =
				targetFolder === '/'
					? note.folder
					: note.folder === targetFolder
						? ''
						: note.folder.startsWith(`${targetFolder}/`)
							? note.folder.slice(targetFolder.length)
							: note.folder;
			if (!options.includeArchived && hasPathSegment(relativeFolder, 'Archived')) return false;
			if (!options.includeLinked && hasPathSegment(relativeFolder, 'Linked')) return false;

			if (targetFolder === '/') {
				return recursive ? true : note.folder === '/';
			}
			if (recursive) {
				return note.folder === targetFolder || note.folder.startsWith(`${targetFolder}/`);
			}
			return note.folder === targetFolder;
		});
	}

	/** Find a note entry by extension-less path, full path, or relative path. */
	async findNote(pathInput: string): Promise<RemoteNoteIndexEntry> {
		const idx = await this.getIndex();
		const norm = normalizeLocalPath(pathInput.trim());
		const base = norm.replace(/\.sbn2?$/i, '');

		const exact =
			idx.notes.find((n) => n.localPath === norm) ??
			idx.notes.find((n) => n.notePath === base) ??
			idx.notes.find((n) => n.notePath.toLowerCase() === base.toLowerCase());

		if (!exact) {
			throw new Error(`Saber note "${pathInput}" was not found on Nextcloud.`);
		}
		return exact;
	}

	/** Download and decrypt an arbitrary remote file by its decrypted local path. */
	async downloadDecryptedFile(localPath: string, remotePath?: string): Promise<Buffer> {
		const km = await this.authenticate();
		let rPath = remotePath;
		if (!rPath) {
			const idx = await this.getIndex();
			const found = idx.allFilesByLocalPath.get(normalizeLocalPath(localPath));
			if (!found) {
				throw new Error(`Referenced file "${localPath}" was not found on Nextcloud.`);
			}
			rPath = found.path;
		}
		const encBytes = await this.dav.get(rPath);
		return decryptFileBytes(encBytes, localPath, km.passwordKey, km.iv);
	}

	/** Download and decrypt a Saber note along with its sidecar assets and external PDFs. */
	async loadNote(noteOrPath: RemoteNoteIndexEntry | string): Promise<LoadedNote> {
		const entry = typeof noteOrPath === 'string' ? await this.findNote(noteOrPath) : noteOrPath;
		const noteBytes = await this.downloadDecryptedFile(entry.localPath, entry.remotePath);
		if (noteBytes.length === 0) {
			throw new Error(
				`Saber note "${entry.localPath}" is empty or deleted on Nextcloud, or its file cannot be decrypted with the configured encryption password.`,
			);
		}
		const note = parseNote(noteBytes, entry.localPath);

		const assets: AssetMap = new Map();
		const assetEntries = [...entry.assetRemotePaths.entries()].sort((a, b) => a[0] - b[0]);
		await Promise.all(
			assetEntries.map(async ([assetIdx, info]) => {
				const data = await this.downloadDecryptedFile(info.localPath, info.remotePath);
				assets.set(assetIdx, { data, mime: 'application/octet-stream' });
			}),
		);

		// Download any external PDFs referenced by pages (`epdf` + `epath`)
		const externalPdfs = new Map<string, Buffer>();
		const extPdfPaths = new Set<string>();
		for (const page of allPages(note)) {
			const imgs = [...(page.backgroundImage ? [page.backgroundImage] : []), ...page.images];
			for (const img of imgs) {
				if (img.isExternalPdf && img.externalPdfPath) {
					extPdfPaths.add(normalizeLocalPath(img.externalPdfPath));
				}
			}
		}
		if (entry.externalPdfRemotePath && extPdfPaths.size === 0) {
			// Also check if any pdf image uses externalPdfRemotePath implicitly
			for (const page of allPages(note)) {
				const imgs = [...(page.backgroundImage ? [page.backgroundImage] : []), ...page.images];
				if (imgs.some((im) => im.isExternalPdf)) {
					extPdfPaths.add(entry.externalPdfRemotePath.localPath);
				}
			}
		}

		const idx = await this.getIndex();
		await Promise.all(
			[...extPdfPaths].map(async (epath) => {
				const davEntry = idx.allFilesByLocalPath.get(epath);
				if (!davEntry) return;
				const pdfBuf = await this.downloadDecryptedFile(epath, davEntry.path);
				externalPdfs.set(epath, pdfBuf);
				// Also key by raw un-normalized path if needed
				if (epath !== `/${epath.replace(/^\/+/, '')}`) {
					externalPdfs.set(epath.replace(/^\/+/, ''), pdfBuf);
				}
			}),
		);

		// Ensure SaberImage.externalPdfPath lookups match normalized paths too
		for (const page of allPages(note)) {
			const imgs = [...(page.backgroundImage ? [page.backgroundImage] : []), ...page.images];
			for (const img of imgs) {
				if (img.isExternalPdf && img.externalPdfPath) {
					const norm = normalizeLocalPath(img.externalPdfPath);
					const buf = externalPdfs.get(norm);
					if (buf && !externalPdfs.has(img.externalPdfPath)) {
						externalPdfs.set(img.externalPdfPath, buf);
					}
				}
			}
		}

		return { entry, note, assets, externalPdfs };
	}

	/**
	 * Recursively resolve all linked notes (`.link` cards) and external PDFs
	 * referenced on the specified pages of `loaded`.
	 */
	async resolveLinkedFiles(
		loaded: LoadedNote,
		pageIndices?: number[],
		visited = new Set<string>(),
	): Promise<ResolvedLinkedItem[]> {
		visited.add(loaded.entry.notePath);
		const refs = extractLinkedReferences(loaded.note, pageIndices);
		const results: ResolvedLinkedItem[] = [];

		for (const ref of refs) {
			if (ref.kind === 'externalPdf') {
				const norm = normalizeLocalPath(ref.targetPath);
				let pdfBytes = loaded.externalPdfs.get(ref.targetPath) ?? loaded.externalPdfs.get(norm);
				if (!pdfBytes) {
					try {
						pdfBytes = await this.downloadDecryptedFile(norm);
					} catch {
						pdfBytes = undefined;
					}
				}
				results.push({
					ref,
					linkedFrom: loaded.entry.localPath,
					rawFiles: pdfBytes
						? [
								{
									displayName: ref.displayName.endsWith('.pdf')
										? ref.displayName
										: `${ref.displayName}.pdf`,
									mime: 'application/pdf',
									extension: 'pdf',
									data: pdfBytes,
								},
							]
						: [],
				});
				continue;
			}

			// ref.kind === 'noteLink'
			const targetBase = normalizeLocalPath(ref.targetPath).replace(/\.sbn2?$/i, '');
			if (visited.has(targetBase)) continue;

			let targetLoaded: LoadedNote | undefined;
			try {
				targetLoaded = await this.loadNote(targetBase);
			} catch {
				// Linked note might have been deleted on Nextcloud; skip gracefully
				continue;
			}

			const rawFiles = extractRawFilesFromLinkedNote(targetLoaded, ref.displayName);
			results.push({
				ref,
				linkedFrom: loaded.entry.localPath,
				loadedNote: targetLoaded,
				rawFiles,
			});

			// Recurse into nested links inside the linked note
			const nested = await this.resolveLinkedFiles(targetLoaded, undefined, visited);
			results.push(...nested);
		}

		return results;
	}
}

/**
 * Extract the underlying original PDF/image embedded inside a linked Saber note
 * (created by Saber's "Link file" action).
 */
function extractRawFilesFromLinkedNote(
	loaded: LoadedNote,
	preferredName: string,
): RawLinkedAsset[] {
	const out: RawLinkedAsset[] = [];
	const seenBufs = new Set<Buffer>();
	const baseMimeInfo = mimeForFilename(preferredName);

	for (const page of allPages(loaded.note)) {
		const imgs = [...(page.backgroundImage ? [page.backgroundImage] : []), ...page.images];
		for (const img of imgs) {
			if (img.kind === 'link') continue;
			let data: Buffer | undefined = img.inline;
			if (!data && img.isExternalPdf && img.externalPdfPath) {
				data =
					loaded.externalPdfs.get(img.externalPdfPath) ??
					loaded.externalPdfs.get(normalizeLocalPath(img.externalPdfPath));
			}
			if (!data && img.assetIndex !== undefined) {
				data = loaded.assets.get(img.assetIndex)?.data;
			}
			if (!data || seenBufs.has(data)) continue;
			seenBufs.add(data);

			const extFromImg = img.ext.replace(/^\./, '').toLowerCase() || baseMimeInfo.extension;
			const hasMatchingExt = preferredName.toLowerCase().endsWith(`.${extFromImg}`);
			const displayName = hasMatchingExt
				? preferredName
				: `${preferredName.replace(/\.[^.]+$/, '')}.${extFromImg}`;
			const { mime, extension } = mimeForFilename(displayName);
			out.push({ displayName, mime, extension, data });
		}
	}

	return out;
}
