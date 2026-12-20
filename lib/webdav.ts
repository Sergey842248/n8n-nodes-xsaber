import { XMLParser } from 'fast-xml-parser';

/** Minimal WebDAV (RFC 4918) client, sufficient for reading Saber's notes. */
export interface DavCredential {
	baseUrl: string;
	username: string;
	password: string;
}

export interface DavEntry {
	/** Remote path relative to the WebDAV root, e.g. `Notes/6cbc....sbe` */
	path: string;
	/** Last path segment */
	name: string;
	isCollection: boolean;
	size?: number;
	lastModified?: Date;
}

export class DavError extends Error {
	constructor(
		public readonly statusCode: number,
		message: string,
		public readonly method: string,
		public readonly path: string,
	) {
		super(message);
		this.name = 'DavError';
	}
}

const parser = new XMLParser({
	ignoreAttributes: false,
	attributeNamePrefix: '@_',
	removeNSPrefix: true,
	parseTagValue: false,
	parseAttributeValue: false,
	trimValues: true,
});

export class WebDavClient {
	private readonly root: string;

	constructor(private readonly cred: DavCredential) {
		let base = cred.baseUrl.replace(/\/+$/, '');
		if (!/^https?:\/\//i.test(base)) base = `https://${base}`;
		this.root = base;
	}

	private get authHeader(): string {
		const token = Buffer.from(`${this.cred.username}:${this.cred.password}`, 'utf8').toString(
			'base64',
		);
		return `Basic ${token}`;
	}

	/** Absolute URL for a WebDAV path (path is relative to the user's DAV root). */
	private url(path: string): string {
		const clean = path.replace(/^\/+/, '');
		const encoded = clean
			.split('/')
			.map((seg) => encodeURIComponent(decodeURIComponent(seg)))
			.join('/');
		return `${this.root}/remote.php/dav/files/${encodeURIComponent(this.cred.username)}/${encoded}`;
	}

	private async request(method: string, path: string, init: RequestInit = {}): Promise<Response> {
		const res = await fetch(this.url(path), {
			...init,
			method,
			headers: {
				Authorization: this.authHeader,
				...((init.headers as Record<string, string>) ?? {}),
			},
		});
		if (!res.ok && res.status !== 207) {
			throw new DavError(
				res.status,
				`WebDAV ${method} ${path} failed: HTTP ${res.status} ${res.statusText}`,
				method,
				path,
			);
		}
		return res;
	}

	async exists(path: string): Promise<boolean> {
		try {
			const res = await this.request('HEAD', path);
			return res.ok;
		} catch (err) {
			if (err instanceof DavError && (err.statusCode === 404 || err.statusCode === 405)) {
				return false;
			}
			throw err;
		}
	}

	/** `PROPFIND` with `Depth: 1`. Returns the direct children of `path`. */
	async list(path: string): Promise<DavEntry[]> {
		const body = `<?xml version="1.0" encoding="utf-8"?>
<d:propfind xmlns:d="DAV:">
  <d:prop>
    <d:displayname/>
    <d:resourcetype/>
    <d:getcontentlength/>
    <d:getlastmodified/>
  </d:prop>
</d:propfind>`;

		let res: Response;
		try {
			res = await this.request('PROPFIND', path, {
				headers: { Depth: '1', 'Content-Type': 'application/xml; charset=utf-8' },
				body,
			});
		} catch (err) {
			if (err instanceof DavError && err.statusCode === 404) return [];
			throw err;
		}

		const xml = await res.text();
		return this.parseMultiStatus(xml, path);
	}

	/** Recursive listing of `path` and all of its sub-directories. */
	async listRecursive(path: string, results: DavEntry[] = []): Promise<DavEntry[]> {
		const entries = await this.list(path);
		for (const entry of entries) {
			if (entry.isCollection) {
				await this.listRecursive(entry.path, results);
			} else {
				results.push(entry);
			}
		}
		return results;
	}

	async get(path: string): Promise<Buffer> {
		const res = await this.request('GET', path);
		const ab = await res.arrayBuffer();
		return Buffer.from(ab);
	}

	private parseMultiStatus(xml: string, requestedPath: string): DavEntry[] {
		let parsed: unknown;
		try {
			parsed = parser.parse(xml);
		} catch {
			return [];
		}
		const root = parsed as Record<string, any>;
		const multistatus = root.multistatus ?? root;
		const responses = toarray(multistatus?.response);
		const entries: DavEntry[] = [];

		for (const response of responses) {
			const href: string | undefined = response?.href;
			if (!href) continue;

			const davPath = hrefToPath(href);
			// Skip the collection itself
			if (normalize(davPath) === normalize(requestedPath)) continue;
			// Skip the DAV root
			if (davPath === '' || davPath === '/') continue;

			const propstat = toarray(response.propstat).find(
				(p) => !p.status || String(p.status).includes('200'),
			);
			const prop = propstat?.prop ?? response.prop ?? {};

			const resourcetype = prop.resourcetype;
			const isCollection =
				typeof resourcetype === 'object' && resourcetype !== null
					? 'collection' in resourcetype
					: false;

			const sizeRaw = prop.getcontentlength;
			const size = sizeRaw !== undefined && sizeRaw !== '' ? Number(sizeRaw) : undefined;
			const lastModified = prop.getlastmodified
				? new Date(String(prop.getlastmodified))
				: undefined;

			entries.push({
				path: davPath,
				name: davPath.split('/').pop() ?? davPath,
				isCollection,
				size: Number.isFinite(size) ? size : undefined,
				lastModified: lastModified && !Number.isNaN(lastModified.getTime()) ? lastModified : undefined,
			});
		}
		return entries;
	}
}

function toarray(value: any): any[] {
	if (value === undefined || value === null) return [];
	return Array.isArray(value) ? value : [value];
}

function normalize(p: string): string {
	const n = p.replace(/\/+$/, '');
	return n;
}

/** `/remote.php/dav/files/alice/Notes/x.sbe` -> `Notes/x.sbe` */
function hrefToPath(href: string): string {
	let path: string;
	try {
		const u = new URL(href, 'http://localhost');
		path = decodeURIComponent(u.pathname);
	} catch {
		path = decodeURIComponent(href);
	}
	const marker = '/remote.php/dav/files/';
	const idx = path.indexOf(marker);
	if (idx >= 0) {
		const rest = path.slice(idx + marker.length);
		const slash = rest.indexOf('/');
		path = slash >= 0 ? rest.slice(slash + 1) : '';
	}
	return path.replace(/^\/+/, '').replace(/\/+$/, '');
}
