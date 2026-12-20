/**
 * The `.xsb` crypto primitives, mirroring `com.xnotes.xsb.XsbCrypto` in the xSaber app
 * (ML-KEM-768 decapsulation, HKDF-SHA-256 key derivation, AES-256-GCM stream opening).
 *
 * ML-KEM-768 comes from `@noble/post-quantum` (FIPS 203, the same parameter set BouncyCastle
 * implements on the app side); HKDF and AES-256-GCM come from `node:crypto`.
 */
import { createDecipheriv, hkdfSync } from 'node:crypto';
import {
	GCM_TAG_SIZE,
	KEY_SIZE,
	KEM_PRIVATE_KEY_SIZE,
	NONCE_SIZE,
	SALT_SIZE,
	SHARED_SECRET_SIZE,
	XsbError,
	type XsbHeader,
} from './format';

type MlKemModule = typeof import('@noble/post-quantum/ml-kem.js');

/**
 * A dynamic `import()` TypeScript (module: commonjs) will not downlevel to a `require`:
 * `@noble/post-quantum` is ESM-only, and a plain `require` of it needs Node >= 22.12. Through
 * `new Function` the real ECMAScript dynamic import runs on every Node n8n supports.
 */
const dynamicImport = new Function('specifier', 'return import(specifier)') as <T>(
	specifier: string,
) => Promise<T>;

let mlkemPromise: Promise<MlKemModule> | null = null;

function loadMlKem(): Promise<MlKemModule> {
	if (!mlkemPromise) {
		mlkemPromise = dynamicImport<MlKemModule>('@noble/post-quantum/ml-kem.js');
	}
	return mlkemPromise;
}

/**
 * Parse an identity private key from its hex form. The app stores the ML-KEM-768 private key
 * (2400 bytes, the FIPS 203 expanded key, exactly what BouncyCastle encodes and what noble's
 * `keygen().secretKey` produces) and hands it out as hex; this accepts whitespace and an
 * optional `0x` prefix around the hex, and nothing else.
 */
export function parseIdentityKey(hex: string): Uint8Array {
	const cleaned = hex.trim().replace(/^0x/i, '').replace(/\s+/g, '');
	if (cleaned.length === 0) {
		throw new XsbError(
			'XSB_NO_KEY',
			'no .xsb identity key was provided',
			'Add the device identity private key (hex) to the "xSaber .xsb Identity Key" field of the xsaberApi credential. It is exported from the device\'s xsb_identity.kem identity file in xSaber.',
		);
	}
	if (cleaned.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(cleaned)) {
		throw new XsbError(
			'XSB_BAD_KEY',
			'the .xsb identity key is not valid hex',
			'Pass the identity private key as an unbroken hex string (4800 hex characters, 2400 bytes).',
		);
	}
	const key = Buffer.from(cleaned, 'hex');
	if (key.length !== KEM_PRIVATE_KEY_SIZE) {
		throw new XsbError(
			'XSB_BAD_KEY',
			`the .xsb identity key is ${key.length} bytes; an ML-KEM-768 private key is ${KEM_PRIVATE_KEY_SIZE} bytes`,
			'Export the full 2400-byte (4800 hex characters) identity private key from the device identity file, not a truncated copy.',
		);
	}
	return new Uint8Array(key);
}

/**
 * Open the file's ML-KEM-768 ciphertext with the identity private key, recovering the shared
 * secret. A key whose own bytes are inconsistent (a truncated or corrupted key) fails noble's
 * internal check and reads as a bad key; a well-formed key belonging to a *different* identity
 * yields a different shared secret, which fails later at the AEAD tag instead.
 */
export async function decapsulateSharedSecret(
	header: XsbHeader,
	privateKey: Uint8Array,
): Promise<Uint8Array> {
	const { ml_kem768 } = await loadMlKem();
	try {
		const shared = await ml_kem768.decapsulate(header.kemCiphertext, privateKey);
		return new Uint8Array(shared);
	} catch (err) {
		throw new XsbError(
			'XSB_BAD_KEY',
			`the .xsb identity key is not a usable ML-KEM-768 private key (${(err as Error).message})`,
			'Re-export the identity private key (2400 bytes / 4800 hex characters) from the device identity file.',
		);
	}
}

/**
 * HKDF-SHA-256 over the shared secret with the per-file salt and the info label as the domain
 * separator: one 32-byte key per stream (`xsb-meta-v1` for `meta.bin`, `xsb-body-v1` for
 * `body.bin`).
 */
export function deriveStreamKey(
	sharedSecret: Uint8Array,
	salt: Uint8Array,
	label: string,
): Buffer {
	if (salt.length !== SALT_SIZE) {
		throw new XsbError(
			'XSB_MALFORMED_HEADER',
			`the .xsb header carries a ${salt.length}-byte salt; the format defines ${SALT_SIZE}`,
		);
	}
	if (sharedSecret.length !== SHARED_SECRET_SIZE) {
		throw new XsbError(
			'XSB_AUTH_FAILED',
			'the ML-KEM shared secret is the wrong size; the file is keyed for another identity',
		);
	}
	const key = hkdfSync('sha256', sharedSecret, salt, Buffer.from(label, 'ascii'), KEY_SIZE);
	return Buffer.from(key);
}

/**
 * Open one sealed stream: `nonce (12) || ciphertext || tag (16)` under AES-256-GCM, with the
 * header bytes followed by the entry name as AAD. A tampered byte, a truncated file and a
 * wrong key all fail the tag, which is the one honest "these are not the bytes that were
 * written" signal the format has.
 */
export function openSealedStream(
	sealed: Uint8Array,
	key: Buffer,
	aad: Uint8Array,
	entryName: string,
): Buffer {
	if (sealed.length <= NONCE_SIZE + GCM_TAG_SIZE) {
		throw new XsbError(
			'XSB_TRUNCATED',
			`a truncated .xsb stream: ${entryName} holds no ciphertext`,
		);
	}
	const nonce = Buffer.from(sealed.subarray(0, NONCE_SIZE));
	const tag = Buffer.from(sealed.subarray(sealed.length - GCM_TAG_SIZE));
	const ciphertext = Buffer.from(sealed.subarray(NONCE_SIZE, sealed.length - GCM_TAG_SIZE));
	try {
		const decipher = createDecipheriv('aes-256-gcm', key, nonce);
		decipher.setAAD(Buffer.from(aad));
		decipher.setAuthTag(tag);
		return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
	} catch {
		throw new XsbError(
			'XSB_AUTH_FAILED',
			`${entryName} did not authenticate (tampered, or keyed for another device)`,
			'The .xsb is bound to the identity that wrote it: check the xsbIdentityKey credential, or re-export the identity private key from the device.',
		);
	}
}