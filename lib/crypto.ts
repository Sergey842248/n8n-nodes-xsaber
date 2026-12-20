/**
 * Crypto layer for Saber notes.
 *
 * Reverse-engineered from Saber's source:
 *   - lib/data/nextcloud/nextcloud_client_extension.dart
 *   - lib/data/nextcloud/saber_syncer.dart
 *
 * Scheme:
 *   passwordKey = SHA256(utf8(encPassword + reproducibleSalt))   (32 bytes)
 *   iv          = base64decode(config.sbc.iv)                    (16 bytes)
 *   cipher      = AES-256 in SIC (= CTR) mode with PKCS7 padding
 *               = pointycastle PaddedBlockCipher('AES/SIC/PKCS7')
 *
 * Both file *paths* and file *contents* are encrypted with passwordKey + iv.
 * `config.sbc`'s `key` field is an encrypted copy of a stored 32-byte key; Saber
 * only uses it to verify that the encryption password is still correct.
 *
 * Verified byte-for-byte against a Dart reference implementation built with
 * encrypt@5.0.3 + pointycastle@3.9.1, the exact versions Saber depends on.
 */
import { createCipheriv, createDecipheriv, createHash } from 'crypto';

/** Salt Saber appends to the encryption password before hashing. */
export const SABER_SALT = '8MnPs64@R&mF8XjWeLrD';
const BLOCK_SIZE = 16;

export interface SaberKeyMaterial {
	/** Key used for every path and file payload. */
	passwordKey: Buffer;
	/** The IV used to decrypt payloads: the one from `config.sbc`, or the fallback IV when it was missing. */
	iv: Buffer;
	/** The stored (but unused-for-payload) 32-byte key, kept for diagnostics; null without a readable `.sbc`. */
	storedKey: Buffer | null;
	/** The parsed `config.sbc`, or null when the file was missing or unusable. */
	config: Record<string, string> | null;
	/** True when `iv` is the fallback because no usable `config.sbc` was available. */
	ivFallback: boolean;
}

/**
 * The IV xSaber writes its own `.xsb` files with. Saber's `config.sbc` is the usual source of the
 * IV for legacy `.sbe` files; when that file is not available (an `.xsb`-only folder, or a folder
 * that no longer holds the sync settings) the files are still decryptable because their content is
 * encrypted with `passwordKey` plus this IV.
 */
export const SABER_FALLBACK_IV: Buffer = Buffer.alloc(16, 0);


export class SaberCryptoError extends Error {
	constructor(
		message: string,
		public readonly code: string,
	) {
		super(message);
		this.name = 'SaberCryptoError';
	}
}

/** `passwordKey = sha256(encPassword + salt)` */
export function derivePasswordKey(encPassword: string): Buffer {
	return createHash('sha256').update(Buffer.from(encPassword + SABER_SALT, 'utf8')).digest();
}

function pkcs7Unpad(buf: Buffer): Buffer {
	if (buf.length === 0) return buf;
	const pad = buf[buf.length - 1];
	if (!(pad >= 1 && pad <= BLOCK_SIZE)) {
		throw new SaberCryptoError('Invalid or corrupted pad block', 'SABER_BAD_PADDING');
	}
	for (let i = 1; i <= pad; i++) {
		if (buf[buf.length - i] !== pad) {
			throw new SaberCryptoError('Invalid or corrupted pad block', 'SABER_BAD_PADDING');
		}
	}
	return buf.subarray(0, buf.length - pad);
}

/** AES-256-SIC decrypt + PKCS7 unpad. */
export function aesSicDecrypt(ciphertext: Buffer, key: Buffer, iv: Buffer): Buffer {
	if (ciphertext.length === 0) return Buffer.alloc(0);
	if (ciphertext.length % BLOCK_SIZE !== 0) {
		throw new SaberCryptoError(
			`Ciphertext length ${ciphertext.length} is not a multiple of the block size`,
			'SABER_BAD_LENGTH',
		);
	}
	const d = createDecipheriv('aes-256-ctr', key, iv);
	d.setAutoPadding(false);
	const out = Buffer.concat([d.update(ciphertext), d.final()]);
	return pkcs7Unpad(out);
}

/** AES-256-SIC encrypt with PKCS7 padding. */
export function aesSicEncrypt(plaintext: Buffer, key: Buffer, iv: Buffer): Buffer {
	const pad = BLOCK_SIZE - (plaintext.length % BLOCK_SIZE);
	const padded = Buffer.concat([plaintext, Buffer.alloc(pad, pad)]);
	const c = createCipheriv('aes-256-ctr', key, iv);
	c.setAutoPadding(false);
	return Buffer.concat([c.update(padded), c.final()]);
}

/**
 * Parse Saber's `Saber/config.sbc` and derive the working key material.
 * Throws `SABER_WRONG_PASSWORD` when the encryption password does not match.
 */
export function decryptConfig(configJson: string | Record<string, unknown>, encPassword: string): SaberKeyMaterial {
	const cfg: Record<string, any> =
		typeof configJson === 'string' ? JSON.parse(configJson) : (configJson as Record<string, any>);

	if (!cfg || typeof cfg.key !== 'string' || typeof cfg.iv !== 'string') {
		throw new SaberCryptoError(
			'Invalid Saber config.sbc: missing "key" or "iv" fields',
			'SABER_BAD_CONFIG',
		);
	}

	const iv = Buffer.from(cfg.iv, 'base64');
	if (iv.length !== BLOCK_SIZE) {
		throw new SaberCryptoError(
			`Invalid Saber config.sbc: IV must be ${BLOCK_SIZE} bytes, got ${iv.length}`,
			'SABER_BAD_CONFIG',
		);
	}

	const passwordKey = derivePasswordKey(encPassword);

	// Unwrapping `key` doubles as password verification.
	let storedKey: Buffer | null = null;
	try {
		const unwrapped = aesSicDecrypt(Buffer.from(cfg.key, 'base64'), passwordKey, iv);
		const b64 = unwrapped.toString('utf8');
		if (/^[A-Za-z0-9+/]+={0,2}$/.test(b64)) {
			const candidate = Buffer.from(b64, 'base64');
			if (candidate.length === 32) storedKey = candidate;
		}
	} catch {
		storedKey = null;
	}

	if (storedKey === null) {
		throw new SaberCryptoError(
			'Wrong encryption password: Saber/config.sbc could not be decrypted',
			'SABER_WRONG_PASSWORD',
		);
	}

	const config: Record<string, string> = {};
	for (const [k, v] of Object.entries(cfg)) {
		if (typeof v === 'string') config[k] = v;
	}

	return { passwordKey, iv, storedKey, config, ivFallback: false };
}

/**
 * Key material for a server whose `Saber/config.sbc` is missing or unreadable: the password key
 * is derived from the password alone, and the IV is xSaber's default. Used when the notes live
 * in an `.xsb`-only folder, so the legacy notes can still be read.
 */
export function deriveFallbackKeyMaterial(
	encPassword: string,
	iv: Buffer = SABER_FALLBACK_IV,
): SaberKeyMaterial {
	return {
		passwordKey: derivePasswordKey(encPassword),
		iv,
		storedKey: null,
		config: null,
		ivFallback: true,
	};
}

/** Remote file name (hex) -> local relative path, e.g. `/folder/note.sbn2`. */
export function decryptPathHex(hex: string, passwordKey: Buffer, iv: Buffer): string {
	const buf = aesSicDecrypt(Buffer.from(hex, 'hex'), passwordKey, iv).toString('utf8');
	// Saber has a historical bug where some paths were stored starting with `null/`.
	return buf.startsWith('null/') ? buf.slice('null/'.length - 1) : buf;
}

/** Local relative path -> remote file name (hex). */
export function encryptPathHex(path: string, passwordKey: Buffer, iv: Buffer): string {
	return aesSicEncrypt(Buffer.from(path, 'utf8'), passwordKey, iv).toString('hex');
}

/**
 * Decrypt a downloaded remote file.
 * Legacy `.sbn` notes are stored as base64 text, everything else as raw bytes.
 */
export function decryptFileBytes(
	encryptedBytes: Buffer,
	localPath: string,
	passwordKey: Buffer,
	iv: Buffer,
): Buffer {
	if (encryptedBytes.length === 0) return Buffer.alloc(0);
	if (localPath.endsWith('.sbn')) {
		const b64 = encryptedBytes.toString('utf8').trim();
		return aesSicDecrypt(Buffer.from(b64, 'base64'), passwordKey, iv);
	}
	return aesSicDecrypt(encryptedBytes, passwordKey, iv);
}

export function encryptFileBytes(
	plainBytes: Buffer,
	localPath: string,
	passwordKey: Buffer,
	iv: Buffer,
): Buffer {
	if (plainBytes.length === 0) return Buffer.alloc(0);
	if (localPath.endsWith('.sbn')) {
		return Buffer.from(aesSicEncrypt(plainBytes, passwordKey, iv).toString('base64'), 'utf8');
	}
	return aesSicEncrypt(plainBytes, passwordKey, iv);
}
