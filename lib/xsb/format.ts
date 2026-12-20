/**
 * The `.xsb` (xSaber Bundle) container format: constants and the plaintext header of `fmt.bin`.
 *
 * This mirrors the Kotlin implementation in the xSaber app
 * (`com.xnotes.xsb.XsbFormat` / `com.xnotes.xsb.XsbHeader`, see the app repo's
 * `docs/xsb-format.md` for the full specification) — same magic, same version, same algorithm
 * ids, same header layout, so a reader here and a writer there agree byte for byte.
 *
 * A `.xsb` is a ZIP archive with exactly three entries:
 *
 * | entry      | contents                                                        |
 * |------------|-----------------------------------------------------------------|
 * | `fmt.bin`  | [XsbHeader]: magic, versions, algorithm ids, salt, KEM ciphertext |
 * | `meta.bin` | `XsbMetadata` JSON, AES-256-GCM sealed under the meta key        |
 * | `body.bin` | the document payload, sealed under the body key                 |
 *
 * Unknown entry names are a newer format's and are ignored, never an error.
 */

/** File magic, the first four bytes of every `.xsb` and of its `fmt.bin` header. */
export const XSB_MAGIC = 'XSB1';

/** Container format version this build writes; a reader refuses anything newer. */
export const XSB_VERSION = 1;

/** Schema version of the metadata JSON inside `meta.bin`. */
export const XSB_META_VERSION = 1;

/** The header entry (`fmt.bin`) of the zip. */
export const ENTRY_HEADER = 'fmt.bin';

/** The metadata entry (`meta.bin`) of the zip. */
export const ENTRY_META = 'meta.bin';

/** The document payload entry (`body.bin`) of the zip. */
export const ENTRY_BODY = 'body.bin';

/** ML-KEM-768 (FIPS 203): the KEM every `.xsb` is keyed with. */
export const KEM_MLKEM_768 = 1;

/** HKDF-SHA-256: how the KEM shared secret becomes per-stream keys. */
export const KDF_HKDF_SHA256 = 2;

/** AES-256-GCM with a 128-bit tag: how every stream is sealed. */
export const AEAD_AES_256_GCM = 3;

/** HKDF info label for the key sealing `meta.bin`. */
export const LABEL_META = 'xsb-meta-v1';

/** HKDF info label for the key sealing `body.bin`. */
export const LABEL_BODY = 'xsb-body-v1';

/** An ML-KEM-768 encapsulation (public) key: 1184 bytes. */
export const KEM_PUBLIC_KEY_SIZE = 1184;

/** An ML-KEM-768 decapsulation (private) key: 2400 bytes (the expanded key). */
export const KEM_PRIVATE_KEY_SIZE = 2400;

/** An ML-KEM-768 ciphertext (what the encapsulate step hands the recipient): 1088 bytes. */
export const KEM_CIPHERTEXT_SIZE = 1088;

/** The shared secret ML-KEM hands both sides: 32 bytes, never stored, only HKDF input. */
export const SHARED_SECRET_SIZE = 32;

/** The HKDF salt, one per file: 16 random bytes written into the header. */
export const SALT_SIZE = 16;

/** The AES-GCM nonce, one per sealed stream, prefixed to its ciphertext: 12 bytes. */
export const NONCE_SIZE = 12;

/** Derived key length, and the AES key length: 32 bytes (AES-256). */
export const KEY_SIZE = 32;

/** AES-GCM authentication tag length in bytes. */
export const GCM_TAG_SIZE = 16;

/** The fixed part of a header (`fmt.bin`): 4 magic bytes plus 8 parameter bytes. */
export const HEADER_FIXED = 12;

/** Every failure mode of the reader, as a code so callers can branch without string matching. */
export type XsbErrorCode =
	| 'XSB_NOT_A_FILE'
	| 'XSB_NEWER_VERSION'
	| 'XSB_MALFORMED_HEADER'
	| 'XSB_UNSUPPORTED_PARAMS'
	| 'XSB_TRUNCATED'
	| 'XSB_NO_KEY'
	| 'XSB_BAD_KEY'
	| 'XSB_AUTH_FAILED'
	| 'XSB_BAD_METADATA';

/**
 * A `.xsb` could not be read: the bytes are not one (or a newer one), they were tampered with,
 * or they are keyed for a different device identity. The [code] says which, the [hint] (when
 * present) says what to do about it.
 */
export class XsbError extends Error {
	constructor(
		public readonly code: XsbErrorCode,
		message: string,
		public readonly hint?: string,
	) {
		super(message);
		this.name = 'XsbError';
	}
}

/** The plaintext header of a `.xsb`, the whole of its `fmt.bin`. */
export interface XsbHeader {
	version: number;
	kemId: number;
	kdfId: number;
	aeadId: number;
	/** Per-file HKDF salt. */
	salt: Uint8Array;
	/** This file's ML-KEM-768 encapsulation. */
	kemCiphertext: Uint8Array;
}

/**
 * Serialize a header the way the app writes it: magic (4 ASCII) | version | kem id | kdf id |
 * aead id | reserved | salt length | KEM ciphertext length (2, big-endian) | salt | KEM ct.
 */
export function serializeXsbHeader(header: XsbHeader): Uint8Array {
	const out = new Uint8Array(HEADER_FIXED + header.salt.length + header.kemCiphertext.length);
	for (let i = 0; i < 4; i++) out[i] = XSB_MAGIC.charCodeAt(i);
	out[4] = header.version & 0xff;
	out[5] = header.kemId & 0xff;
	out[6] = header.kdfId & 0xff;
	out[7] = header.aeadId & 0xff;
	out[8] = 0; // reserved
	out[9] = header.salt.length & 0xff;
	out[10] = (header.kemCiphertext.length >> 8) & 0xff;
	out[11] = header.kemCiphertext.length & 0xff;
	out.set(header.salt, HEADER_FIXED);
	out.set(header.kemCiphertext, HEADER_FIXED + header.salt.length);
	return out;
}

/**
 * Parse the bytes of a `fmt.bin`. Throws an [XsbError] saying which of the three cases it is:
 * not a `.xsb` at all (bad magic or lengths that do not add up), one written by a newer build
 * (a version above [XSB_VERSION]), or a malformed one.
 */
export function parseXsbHeader(bytes: Uint8Array): XsbHeader {
	if (bytes.length < HEADER_FIXED) {
		throw new XsbError(
			'XSB_MALFORMED_HEADER',
			'not an .xsb file: its fmt.bin header is shorter than the 12 fixed bytes',
		);
	}
	let magic = '';
	for (let i = 0; i < 4; i++) magic += String.fromCharCode(bytes[i]);
	if (magic !== XSB_MAGIC) {
		throw new XsbError('XSB_NOT_A_FILE', 'not an .xsb file: the header magic is not "XSB1"');
	}
	const version = bytes[4] & 0xff;
	if (version > XSB_VERSION) {
		throw new XsbError(
			'XSB_NEWER_VERSION',
			`written by a newer version of xSaber (an .xsb v${version}; this node reads v${XSB_VERSION})`,
			'Update the n8n-nodes-xsaber node to read this file.',
		);
	}
	const saltLength = bytes[9] & 0xff;
	const kemLength = ((bytes[10] & 0xff) << 8) | (bytes[11] & 0xff);
	if (saltLength <= 0 || kemLength <= 0 || bytes.length !== HEADER_FIXED + saltLength + kemLength) {
		throw new XsbError(
			'XSB_MALFORMED_HEADER',
			'not an .xsb file this build can read: the fmt.bin header lengths do not add up',
		);
	}
	return {
		version,
		kemId: bytes[5] & 0xff,
		kdfId: bytes[6] & 0xff,
		aeadId: bytes[7] & 0xff,
		salt: bytes.slice(HEADER_FIXED, HEADER_FIXED + saltLength),
		kemCiphertext: bytes.slice(HEADER_FIXED + saltLength, bytes.length),
	};
}

/**
 * Refuse a header whose kem/kdf/aead ids are not the ones the format defines, and whose salt
 * and KEM ciphertext are not the right sizes: an unknown combination is a file this build
 * cannot open, not one it should guess at.
 */
export function requireSupportedParameters(header: XsbHeader): void {
	if (
		header.kemId !== KEM_MLKEM_768 ||
		header.kdfId !== KDF_HKDF_SHA256 ||
		header.aeadId !== AEAD_AES_256_GCM
	) {
		throw new XsbError(
			'XSB_UNSUPPORTED_PARAMS',
			`unsupported .xsb crypto parameters: kem=${header.kemId} kdf=${header.kdfId} aead=${header.aeadId}`,
			'This node reads ML-KEM-768 + HKDF-SHA-256 + AES-256-GCM .xsb files only.',
		);
	}
	if (
		header.salt.length !== SALT_SIZE ||
		header.kemCiphertext.length !== KEM_CIPHERTEXT_SIZE
	) {
		throw new XsbError(
			'XSB_MALFORMED_HEADER',
			`malformed .xsb header parameters: saltLen=${header.salt.length} kemLen=${header.kemCiphertext.length}`,
		);
	}
}