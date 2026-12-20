/**
 * The `.xsb` container reader — mirroring `com.xnotes.xsb.XsbContainer`'s read path in the
 * xSaber app: unzip, parse `fmt.bin`, decapsulate with the identity private key, derive the
 * per-stream keys, open `meta.bin` (and, when asked, `body.bin`), and parse the metadata JSON.
 *
 * The body is the note/canvas codec's own bundle, itself a zip — for this node it is opaque
 * bytes, handed back so a workflow can fetch the document payload beside its metadata.
 */
import { unzip } from '../zip';
import {
	decapsulateSharedSecret,
	deriveStreamKey,
	openSealedStream,
	parseIdentityKey,
} from './crypto';
import {
	ENTRY_BODY,
	ENTRY_HEADER,
	ENTRY_META,
	LABEL_BODY,
	LABEL_META,
	parseXsbHeader,
	requireSupportedParameters,
	serializeXsbHeader,
	XsbError,
	type XsbHeader,
} from './format';
import { parseXsbMetadata, type XsbMetadata } from './metadata';

/** A fully opened `.xsb`: its parsed header, its metadata, and its body (when read). */
export interface XsbBundle {
	header: XsbHeader;
	metadata: XsbMetadata;
	/** The decrypted document payload, or null when opened with `withBody: false`. */
	body: Buffer | null;
	/** The entry names the archive carried (unknown names are a newer format's). */
	entryNames: string[];
}

export interface ReadXsbOptions {
	/** Read `body.bin` too (default). When false, only the metadata is opened. */
	withBody?: boolean;
}

/** Read the zip, keeping the three entries the format defines and ignoring any other. */
function readEntries(bytes: Uint8Array): Map<string, Buffer> {
	let entries: Map<string, Buffer>;
	try {
		entries = unzip(Buffer.from(bytes));
	} catch {
		throw new XsbError('XSB_NOT_A_FILE', 'not an .xsb file: it is not a readable ZIP archive');
	}
	const out = new Map<string, Buffer>();
	for (const name of [ENTRY_HEADER, ENTRY_META, ENTRY_BODY]) {
		const data = entries.get(name);
		if (data) out.set(name, data);
	}
	if (out.size === 0) {
		throw new XsbError(
			'XSB_NOT_A_FILE',
			`not an .xsb file: the archive holds none of ${ENTRY_HEADER}, ${ENTRY_META}, ${ENTRY_BODY}`,
		);
	}
	return out;
}

/**
 * Open one `.xsb` with the device identity private key (hex). Throws an [XsbError] whose
 * message names the step that failed — not a `.xsb`, a newer version, a wrong or missing key,
 * a tampered entry — so a caller reports the actionable one.
 */
export async function readXsbBundle(
	bytes: Uint8Array,
	identityKeyHex: string,
	options: ReadXsbOptions = {},
): Promise<XsbBundle> {
	const withBody = options.withBody !== false;
	const entries = readEntries(bytes);

	const headerBytes = entries.get(ENTRY_HEADER);
	if (!headerBytes) {
		throw new XsbError('XSB_TRUNCATED', `a truncated .xsb: it has no ${ENTRY_HEADER}`);
	}
	const header = parseXsbHeader(headerBytes);
	requireSupportedParameters(header);

	const privateKey = parseIdentityKey(identityKeyHex);
	const sharedSecret = await decapsulateSharedSecret(header, privateKey);

	// The AAD binds a stream to this file and this entry: the header bytes followed by the
	// entry name, both public values recomputed by the reader.
	const headerRaw = serializeXsbHeader(header);
	const aad = (entryName: string): Uint8Array => {
		const nameBytes = Buffer.from(entryName, 'ascii');
		const aad = new Uint8Array(headerRaw.length + nameBytes.length);
		aad.set(headerRaw, 0);
		aad.set(nameBytes, headerRaw.length);
		return aad;
	};

	const sealedMeta = entries.get(ENTRY_META);
	if (!sealedMeta) {
		throw new XsbError('XSB_TRUNCATED', `a truncated .xsb: it has no ${ENTRY_META}`);
	}
	const metaPlain = openSealedStream(
		sealedMeta,
		deriveStreamKey(sharedSecret, header.salt, LABEL_META),
		aad(ENTRY_META),
		ENTRY_META,
	);
	const metadata = parseXsbMetadata(metaPlain);

	let body: Buffer | null = null;
	if (withBody) {
		const sealedBody = entries.get(ENTRY_BODY);
		if (!sealedBody) {
			throw new XsbError('XSB_TRUNCATED', `a truncated .xsb: it has no ${ENTRY_BODY}`);
		}
		body = openSealedStream(
			sealedBody,
			deriveStreamKey(sharedSecret, header.salt, LABEL_BODY),
			aad(ENTRY_BODY),
			ENTRY_BODY,
		);
	}

	return { header, metadata, body, entryNames: [...entries.keys()] };
}

/** Read the metadata of a `.xsb` and nothing else: what a listing filters by. */
export async function readXsbMetadata(
	bytes: Uint8Array,
	identityKeyHex: string,
): Promise<XsbMetadata> {
	const bundle = await readXsbBundle(bytes, identityKeyHex, { withBody: false });
	return bundle.metadata;
}

