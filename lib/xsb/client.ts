/**
 * The WebDAV side of `.xsb`: list the `.xsb` files of a folder, fetch one, and open it with the
 * device identity key. The listing and the path resolution mirror how the app syncs
 * (`docs/xsb-format.md` §9: one container per note, named `name.xsb`, sealed before it leaves
 * the device), so a cloud folder holds encrypted files only and the metadata travels with them.
 */
import { DavError, WebDavClient, type DavCredential, type DavEntry } from '../webdav';
import { parseIdentityKey } from './crypto';
import type { XsbFileLocation } from './describe';
import { XsbError } from './format';
import { readXsbBundle, type ReadXsbOptions, type XsbBundle } from './reader';

/** An `.xsb` file as the folder listing reports it. */
export type XsbFileEntry = XsbFileLocation;

/** A read `.xsb`: where it came from, its header, its metadata and (when read) its body. */
export interface XsbFileContents {
	entry: XsbFileEntry;
	header: XsbBundle['header'];
	metadata: XsbBundle['metadata'];
	body: Buffer | null;
}

export interface ListXsbFilesOptions {
	/** Folder to list, in local form (`/School`); `/` (the Nextcloud files root) by default. */
	folderPath?: string;
	/** Include subfolders. Default true. */
	recursive?: boolean;
	/** Include files inside "Archived" folders. Default false. */
	includeArchived?: boolean;
}

function normalizeLocalPath(p: string): string {
	const cleaned = '/' + p.replace(/\\/g, '/').replace(/^\/+/, '').replace(/\/+$/, '');
	return cleaned === '' ? '/' : cleaned;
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

/** WebDAV path for a local path; `/` is the Nextcloud files root (`''`). */
function remotePathFor(localPath: string): string {
	const normalized = normalizeLocalPath(localPath);
	if (normalized === '/') return '';
	return normalized.slice(1);
}

function toXsbEntry(entry: DavEntry): XsbFileEntry {
	const name = entry.name;
	const localPath = normalizeLocalPath(entry.path);
	const stem = name.replace(/\.xsb$/i, '');
	return {
		path: entry.path,
		localPath,
		folder: parentFolderOf(localPath),
		name,
		stem,
		size: entry.size,
		lastModified: entry.lastModified,
	};
}

export class XsbClient {
	public readonly dav: WebDavClient;

	constructor(
		davCred: DavCredential,
		private readonly identityKeyHex = '',
	) {
		this.dav = new WebDavClient(davCred);
	}

	/** The identity private key, parsed once and validated — a clean failure before any download. */
	requireIdentityKey(): Uint8Array {
		return parseIdentityKey(this.identityKeyHex);
	}

	/** List the `.xsb` files of a folder, optionally recursive, optionally including Archived. */
	async listXsbFiles(options: ListXsbFilesOptions = {}): Promise<XsbFileEntry[]> {
		const folderPath =
			!options.folderPath || options.folderPath.trim() === '' || options.folderPath.trim() === '/'
				? '/'
				: normalizeLocalPath(options.folderPath.trim());
		const recursive = options.recursive ?? true;
		const includeArchived = options.includeArchived ?? false;

		const root = remotePathFor(folderPath);
		let entries: DavEntry[];
		if (recursive) {
			entries = await this.dav.listRecursive(root);
		} else {
			entries = (await this.dav.list(root)).filter((e) => !e.isCollection);
		}

		const out: XsbFileEntry[] = [];
		for (const entry of entries) {
			if (entry.isCollection) continue;
			if (!entry.name.toLowerCase().endsWith('.xsb')) continue;
			// A remotely deleted file is a 0-byte placeholder, as in Saber's index.
			if (entry.size !== undefined && entry.size <= 0) continue;
			const xsb = toXsbEntry(entry);
			// "Archived" hides archived subfolders, but a folder the user picked explicitly
			// (even an archived one) always yields its own files.
			const relativeFolder =
				folderPath === '/'
					? xsb.folder
					: xsb.folder === folderPath
						? ''
						: xsb.folder.startsWith(`${folderPath}/`)
							? xsb.folder.slice(folderPath.length)
							: xsb.folder;
			if (!includeArchived && hasPathSegment(relativeFolder, 'Archived')) continue;
			out.push(xsb);
		}
		return out.sort((a, b) => a.localPath.localeCompare(b.localPath));
	}

	/**
	 * List the folders that hold `.xsb` files, by walking the collection tree. The plaintext
	 * folder names of the new format, so a folder search works even when the folder holds no
	 * legacy `.sbe` notes.
	 */
	async listFolders(options: { includeArchived?: boolean } = {}): Promise<string[]> {
		const includeArchived = options.includeArchived ?? false;
		const folders = new Set<string>(['/']);
		const walk = async (remotePath: string, localFolder: string): Promise<void> => {
			const children = await this.dav.list(remotePath);
			for (const child of children) {
				if (!child.isCollection) continue;
				const local = localFolder === '/' ? `/${child.name}` : `${localFolder}/${child.name}`;
				if (!includeArchived && hasPathSegment(local, 'Archived')) continue;
				folders.add(local);
				await walk(child.path, local);
			}
		};
		try {
			await walk('', '/');
		} catch (err) {
			if (err instanceof DavError && err.statusCode === 404) return ['/'];
			throw err;
		}
		return [...folders].sort((a, b) => a.localeCompare(b));
	}

	/** Download and open an `.xsb` from a listing entry. */
	async readXsbFile(
		entry: XsbFileEntry,
		options: ReadXsbOptions = {},
	): Promise<XsbFileContents> {
		const bytes = await this.dav.get(entry.path);
		const bundle = await readXsbBundle(bytes, this.identityKeyHex, options);
		return { entry, header: bundle.header, metadata: bundle.metadata, body: bundle.body };
	}

	/**
	 * Download and open an `.xsb` by the path the user typed: either a WebDAV-relative path
	 * (`Notes/School/Math.xsb`) or a local one (`/Notes/School/Math.xsb`, with or without the
	 * `.xsb` extension).
	 */
	async readXsbFileByPath(
		pathInput: string,
		options: ReadXsbOptions = {},
	): Promise<XsbFileContents> {
		const raw = pathInput.trim();
		if (raw === '') {
			throw new XsbError('XSB_NOT_A_FILE', 'no .xsb file path was given');
		}
		const asDavPath = raw.replace(/^\/+/, '');
		const candidates = [...new Set([asDavPath, `${asDavPath}.xsb`])];

		for (const candidate of candidates) {
			let bytes: Buffer;
			try {
				bytes = await this.dav.get(candidate);
			} catch (err) {
				if (err instanceof DavError && (err.statusCode === 404 || err.statusCode === 405)) {
					continue;
				}
				throw err;
			}
			const entry = toXsbEntry({ path: candidate, name: candidate.split('/').pop() ?? candidate, isCollection: false });
			const bundle = await readXsbBundle(bytes, this.identityKeyHex, options);
			return { entry, header: bundle.header, metadata: bundle.metadata, body: bundle.body };
		}
		throw new XsbError(
			'XSB_NOT_A_FILE',
			`the .xsb file "${raw}" was not found on Nextcloud (looked for ${candidates.join(' and ')})`,
		);
	}
}