const test = require('node:test');
const assert = require('node:assert/strict');
const { createCipheriv, hkdfSync, randomBytes } = require('node:crypto');

const {
	ENTRY_BODY,
	ENTRY_HEADER,
	ENTRY_META,
	HEADER_FIXED,
	KEM_CIPHERTEXT_SIZE,
	LABEL_BODY,
	LABEL_META,
	SALT_SIZE,
	XSB_MAGIC,
	XSB_VERSION,
	XsbError,
	parseXsbHeader,
	serializeXsbHeader,
	requireSupportedParameters,
} = require('../dist/lib/xsb/format');
const { parseIdentityKey } = require('../dist/lib/xsb/crypto');
const { parseXsbMetadata } = require('../dist/lib/xsb/metadata');
const { matchesXsbFilters } = require('../dist/lib/xsb/filters');
const { describeXsbFile } = require('../dist/lib/xsb/describe');
const { readXsbBundle, readXsbMetadata } = require('../dist/lib/xsb/reader');
const { zip, unzip } = require('../dist/lib/zip');
const { parseXnbBody, buildXnbPageRenders, xnbToSaberNote } = require('../dist/lib/xsb/xnb');
const {
	renderPageRenderPng,
	exportPageRendersToPdf,
	exportNoteToSba,
} = require('../dist/lib/saber/export');

// --- a synthetic .xsb writer, byte for byte what the app writes (§2-§5 of the format spec) ---

let kemPromise = null;
function mlkem() {
	if (!kemPromise) kemPromise = import('@noble/post-quantum/ml-kem.js');
	return kemPromise;
}

/** A fresh ML-KEM-768 identity: `{ publicKey (1184B), secretKey (2400B) }`. */
async function generateIdentity() {
	const { ml_kem768 } = await mlkem();
	return ml_kem768.keygen();
}

function identityHex(keyPair) {
	return Buffer.from(keyPair.secretKey).toString('hex');
}

function headerBytes(salt, ciphertext, overrides = {}) {
	const fixed = Buffer.alloc(HEADER_FIXED);
	Buffer.from(XSB_MAGIC, 'ascii').copy(fixed, 0);
	fixed[4] = overrides.version ?? XSB_VERSION;
	fixed[5] = overrides.kem ?? 1;
	fixed[6] = overrides.kdf ?? 2;
	fixed[7] = overrides.aead ?? 3;
	fixed[8] = 0;
	fixed[9] = salt.length;
	fixed[10] = (ciphertext.length >> 8) & 0xff;
	fixed[11] = ciphertext.length & 0xff;
	return Buffer.concat([fixed, salt, ciphertext]);
}

/** `nonce (12) || ciphertext || tag (16)` under AES-256-GCM, AAD = header bytes || entry name. */
function sealStream(sharedSecret, salt, label, entryName, header, plaintext) {
	const key = hkdfSync('sha256', sharedSecret, salt, Buffer.from(label, 'ascii'), 32);
	const nonce = randomBytes(12);
	const cipher = createCipheriv('aes-256-gcm', key, nonce);
	cipher.setAAD(Buffer.concat([header, Buffer.from(entryName, 'ascii')]));
	return Buffer.concat([nonce, cipher.update(plaintext), cipher.final(), cipher.getAuthTag()]);
}

async function buildXsb(options = {}) {
	const {
		metadata,
		body = Buffer.from('the note bundle itself: a zip of its own', 'utf8'),
		keyPair,
		entries = [ENTRY_HEADER, ENTRY_META, ENTRY_BODY],
		swapLabels = false,
		headerOverrides = {},
		tamper = null,
	} = options;
	const { ml_kem768 } = await mlkem();
	const { cipherText, sharedSecret } = ml_kem768.encapsulate(keyPair.publicKey);
	const salt = randomBytes(16);
	const header = headerBytes(salt, cipherText, headerOverrides);

	const sealedMeta = sealStream(
		sharedSecret,
		salt,
		swapLabels ? LABEL_BODY : LABEL_META,
		ENTRY_META,
		header,
		Buffer.from(JSON.stringify(metadata), 'utf8'),
	);
	const sealedBody = sealStream(
		sharedSecret,
		salt,
		swapLabels ? LABEL_META : LABEL_BODY,
		ENTRY_BODY,
		header,
		body,
	);

	const all = {
		[ENTRY_HEADER]: header,
		[ENTRY_META]: sealedMeta,
		[ENTRY_BODY]: sealedBody,
	};
	const archive = entries.map((name) => ({ name, data: all[name] }));
	return tamper ? tamper(zip(archive)) : zip(archive);
}

const FULL_META = {
	type: 'canvas',
	title: 'Urlaub 2026',
	titles: { de: 'Urlaub', en: 'Holiday' },
	created: 1767225600000,
	modified: 1767312000000,
	size_bytes: 12345,
	page_count: 7,
	page_size: 'A5',
	custom_width_mm: 148.5,
	custom_height_mm: 210.25,
	orientation: 'landscape',
	page_type: 'dots',
	grid: {
		pattern: 'dots',
		pattern_color: [10, 20, 30, 255],
		spacing: 42,
		accent_color: [1, 2, 3, 4],
		params: { line_width: 1.5, margin_mm: 12 },
		colors: { primary: [5, 6, 7, 8] },
	},
	paper_color: [250, 248, 240, 255],
	pens: [
		{
			tool: 'pen',
			base_width: 2.5,
			color: [0, 0, 0, 255],
			pressure_enabled: true,
			pressure_min_factor: 0.4,
			opacity_enabled: false,
			opacity: 0.5,
			pencil: false,
			pencil_grain: 0.65,
		},
		{
			tool: 'pencil',
			base_width: 3,
			color: [90, 90, 90, 255],
			pressure_enabled: false,
			pressure_min_factor: 0.35,
			opacity_enabled: true,
			opacity: 0.8,
			pencil: true,
			pencil_grain: 0.7,
		},
	],
	global: { theme: 'dark', finger_draws: true, detect_shapes: false },
	app_version: '1.2.3',
	format_version: 1,
	extensions: { experiment: 'value' },
};

// --- header parsing ---

test('XSB header: layout round-trip, and the reader rules of §3', async () => {
	const identity = await generateIdentity();
	const { ml_kem768 } = await mlkem();
	const { cipherText } = ml_kem768.encapsulate(identity.publicKey);
	const salt = randomBytes(SALT_SIZE);

	const header = parseXsbHeader(headerBytes(salt, cipherText));
	assert.ok(header.salt.equals(salt));
	assert.ok(header.kemCiphertext.equals(Buffer.from(cipherText)));
	assert.equal(header.version, XSB_VERSION);
	assert.equal(header.kemId, 1);
	assert.equal(header.kdfId, 2);
	assert.equal(header.aeadId, 3);

	// a serialized header is the same bytes the reader just parsed (the AAD depends on it)
	const bytes = Buffer.from(serializeXsbHeader(header));
	assert.equal(bytes.length, HEADER_FIXED + SALT_SIZE + KEM_CIPHERTEXT_SIZE);
	assert.ok(bytes.equals(headerBytes(salt, cipherText)));

	// not an .xsb: wrong magic
	assert.throws(
		() => parseXsbHeader(Buffer.from('ZIP1xxxxxxxxxxxx', 'ascii')),
		(err) => err instanceof XsbError && err.code === 'XSB_NOT_A_FILE',
	);

	// shorter than the 12 fixed bytes
	assert.throws(
		() => parseXsbHeader(Buffer.alloc(11)),
		(err) => err instanceof XsbError && err.code === 'XSB_MALFORMED_HEADER',
	);

	// written by a newer build
	assert.throws(
		() => parseXsbHeader(headerBytes(salt, cipherText, { version: 2 })),
		(err) =>
			err instanceof XsbError &&
			err.code === 'XSB_NEWER_VERSION' &&
			/newer version of xSaber/.test(err.message),
	);

	// lengths that do not add up: a header claiming a 1088-byte ciphertext that carries fewer
	const truncated = headerBytes(salt, cipherText).subarray(0, HEADER_FIXED + SALT_SIZE + 4);
	assert.throws(
		() => parseXsbHeader(truncated),
		(err) => err instanceof XsbError && err.code === 'XSB_MALFORMED_HEADER',
	);

	// a self-consistent header with a wrong salt size parses, and the reader refuses to open it
	const wrongSalt = parseXsbHeader(headerBytes(randomBytes(8), cipherText));
	assert.equal(wrongSalt.salt.length, 8);
	assert.throws(
		() => requireSupportedParameters(wrongSalt),
		(err) => err instanceof XsbError && err.code === 'XSB_MALFORMED_HEADER',
	);
});

// --- reading a whole .xsb ---

test('XSB read: header, metadata and body all decrypt under the identity key', async () => {
	const identity = await generateIdentity();
	const file = await buildXsb({ metadata: FULL_META, keyPair: identity });
	const body = Buffer.from('the note bundle itself: a zip of its own', 'utf8');

	const bundle = await readXsbBundle(file, identityHex(identity));
	assert.equal(bundle.metadata.title, 'Urlaub 2026');
	assert.equal(bundle.metadata.type, 'canvas');
	assert.equal(bundle.body.toString('utf8'), body.toString('utf8'));
	assert.deepEqual(bundle.entryNames.sort(), [ENTRY_BODY, ENTRY_HEADER, ENTRY_META]);
	assert.equal(bundle.header.version, XSB_VERSION);
});

test('XSB read: metadata-only read steps over body.bin', async () => {
	const identity = await generateIdentity();
	const file = await buildXsb({
		metadata: { type: 'note', title: 'Meeting' },
		keyPair: identity,
		entries: [ENTRY_HEADER, ENTRY_META],
	});
	const meta = await readXsbMetadata(file, identityHex(identity));
	assert.equal(meta.title, 'Meeting');
	assert.equal(meta.type, 'note');

	// the same file, asked for its body, is truncated
	await assert.rejects(
		readXsbBundle(file, identityHex(identity), { withBody: true }),
		(err) => err instanceof XsbError && err.code === 'XSB_TRUNCATED',
	);
});

test('XSB read: a newer version, unknown parameters and non-zips fail cleanly', async () => {
	const identity = await generateIdentity();

	const newer = await buildXsb({
		metadata: FULL_META,
		keyPair: identity,
		headerOverrides: { version: 2 },
	});
	await assert.rejects(
		readXsbBundle(newer, identityHex(identity)),
		(err) => err instanceof XsbError && err.code === 'XSB_NEWER_VERSION',
	);

	const otherKem = await buildXsb({
		metadata: FULL_META,
		keyPair: identity,
		headerOverrides: { kem: 2 },
	});
	await assert.rejects(
		readXsbBundle(otherKem, identityHex(identity)),
		(err) => err instanceof XsbError && err.code === 'XSB_UNSUPPORTED_PARAMS',
	);

	await assert.rejects(
		readXsbBundle(Buffer.from('this is not a zip at all', 'utf8'), identityHex(identity)),
		(err) => err instanceof XsbError && err.code === 'XSB_NOT_A_FILE',
	);

	const wrongShape = zip([{ name: 'other.bin', data: Buffer.from('nope') }]);
	await assert.rejects(
		readXsbBundle(wrongShape, identityHex(identity)),
		(err) => err instanceof XsbError && err.code === 'XSB_NOT_A_FILE',
	);
});

// --- the metadata parse ---

test('XSB metadata: every field of §4 parses, with the forgiving defaults', () => {
	const meta = parseXsbMetadata(Buffer.from(JSON.stringify(FULL_META), 'utf8'));

	assert.equal(meta.type, 'canvas');
	assert.equal(meta.title, 'Urlaub 2026');
	assert.deepEqual(meta.titles, { de: 'Urlaub', en: 'Holiday' });
	assert.equal(meta.created, 1767225600000);
	assert.equal(meta.modified, 1767312000000);
	assert.equal(meta.sizeBytes, 12345);
	assert.equal(meta.pageCount, 7);
	assert.equal(meta.pageSize, 'A5');
	assert.equal(meta.customWidthMm, 148.5);
	assert.equal(meta.customHeightMm, 210.25);
	assert.equal(meta.orientation, 'landscape');
	assert.equal(meta.pageType, 'dots');
	assert.deepEqual(meta.grid, {
		pattern: 'dots',
		patternColor: [10, 20, 30, 255],
		spacing: 42,
		accentColor: [1, 2, 3, 4],
		params: { line_width: 1.5, margin_mm: 12 },
		colors: { primary: [5, 6, 7, 8] },
	});
	assert.deepEqual(meta.paperColor, [250, 248, 240, 255]);
	assert.equal(meta.pens.length, 2);
	assert.equal(meta.pens[0].tool, 'pen');
	assert.equal(meta.pens[1].pencil, true);
	assert.equal(meta.pens[1].opacity, 0.8);
	assert.deepEqual(meta.globals, { theme: 'dark', fingerDraws: true, detectShapes: false });
	assert.equal(meta.appVersion, '1.2.3');
	assert.equal(meta.formatVersion, 1);
	assert.deepEqual(meta.extensions, { experiment: 'value' });

	// a pen with no tool id is dropped, as in the app
	const noTool = parseXsbMetadata(
		Buffer.from(JSON.stringify({ pens: [{ base_width: 1 }, { tool: 'pen' }] }), 'utf8'),
	);
	assert.equal(noTool.pens.length, 1);
	assert.equal(noTool.pens[0].tool, 'pen');
});

test('XSB metadata: missing, malformed and unknown fields read as defaults', () => {
	const meta = parseXsbMetadata(Buffer.from('{}', 'utf8'));
	assert.equal(meta.type, 'note');
	assert.equal(meta.title, '');
	assert.deepEqual(meta.titles, {});
	assert.equal(meta.created, 0);
	assert.equal(meta.modified, 0);
	assert.equal(meta.sizeBytes, 0);
	assert.equal(meta.pageCount, 0);
	assert.equal(meta.pageSize, 'A4');
	assert.equal(meta.orientation, 'portrait');
	assert.equal(meta.pageType, null);
	assert.equal(meta.grid.pattern, 'none');
	assert.equal(meta.grid.spacing, 0);
	assert.equal(meta.paperColor, null);
	assert.deepEqual(meta.pens, []);
	assert.deepEqual(meta.globals, { theme: 'system', fingerDraws: false, detectShapes: true });
	assert.equal(meta.appVersion, '');
	assert.equal(meta.formatVersion, 1);
	assert.deepEqual(meta.extensions, {});

	const forgiving = parseXsbMetadata(
		Buffer.from(
			JSON.stringify({
				type: 'scroll',
				created: 'not-a-number',
				page_count: -5,
				paper_color: [1, 2],
				grid: { pattern: 7 },
				pens: 'nope',
				global: 'nope',
				orientation: 'sideways',
				future_key: 'carried through',
				another: { ignored: 'object' },
			}),
			'utf8',
		),
	);
	assert.equal(forgiving.type, 'note');
	assert.equal(forgiving.created, 0);
	assert.equal(forgiving.pageCount, 0);
	assert.equal(forgiving.paperColor, null);
	assert.equal(forgiving.grid.pattern, 'none');
	assert.deepEqual(forgiving.pens, []);
	assert.equal(forgiving.orientation, 'portrait');
	assert.deepEqual(forgiving.extensions, { future_key: 'carried through' });

	assert.throws(
		() => parseXsbMetadata(Buffer.from('{ not json', 'utf8')),
		(err) => err instanceof XsbError && err.code === 'XSB_BAD_METADATA',
	);
});

test('XSB metadata: colours accept the short [r, g, b] form the loader reads', () => {
	const meta = parseXsbMetadata(
		Buffer.from(JSON.stringify({ paper_color: [1, 2, 3] }), 'utf8'),
	);
	assert.deepEqual(meta.paperColor, [1, 2, 3, 255]);
});

// --- the filters ---

function passes(metadata, spec) {
	return matchesXsbFilters(parseXsbMetadata(Buffer.from(JSON.stringify(metadata), 'utf8')), spec);
}

test('XSB filters: an empty filter keeps everything', () => {
	assert.equal(passes(FULL_META, {}), true);
	assert.equal(passes(FULL_META, { pageType: 'any', paperColor: 'any', theme: 'any' }), true);
});

test('XSB filters: type', () => {
	assert.equal(passes(FULL_META, { types: ['canvas'] }), true);
	assert.equal(passes(FULL_META, { types: ['note'] }), false);
	assert.equal(passes(FULL_META, { types: ['note', 'canvas'] }), true);
	assert.equal(passes(FULL_META, { types: [] }), true);
});

test('XSB filters: title contains, case-insensitive, across localized titles', () => {
	assert.equal(passes(FULL_META, { titleContains: 'urlaub' }), true);
	assert.equal(passes(FULL_META, { titleContains: 'URLAUB' }), true);
	assert.equal(passes(FULL_META, { titleContains: 'skiing' }), false);
	assert.equal(passes({ title: '', titles: { de: 'Prüfung' } }, { titleContains: 'prüf' }), true);
});

test('XSB filters: created and modified before / after', () => {
	assert.equal(passes(FULL_META, { createdAfter: 1767225600000 }), true);
	assert.equal(passes(FULL_META, { createdAfter: 1767225600001 }), false);
	assert.equal(passes(FULL_META, { createdBefore: 1767225600000 }), true);
	assert.equal(passes(FULL_META, { createdBefore: 1767225599999 }), false);
	assert.equal(passes(FULL_META, { modifiedAfter: '2025-12-31T23:00:00.000Z' }), true);
	assert.equal(passes(FULL_META, { modifiedBefore: '2026-01-02T23:20:00.000Z' }), true);
	assert.equal(passes(FULL_META, { modifiedAfter: '2030-01-01T00:00:00.000Z' }), false);
	// an unparseable bound is no constraint, never a rejection of everything
	assert.equal(passes(FULL_META, { createdAfter: 'not a date' }), true);
});

test('XSB filters: size bytes and page count ranges', () => {
	assert.equal(passes(FULL_META, { sizeBytesMin: 12345 }), true);
	assert.equal(passes(FULL_META, { sizeBytesMin: 12346 }), false);
	assert.equal(passes(FULL_META, { sizeBytesMax: 12345 }), true);
	assert.equal(passes(FULL_META, { sizeBytesMax: 12344 }), false);
	assert.equal(passes(FULL_META, { pageCountMin: 7 }), true);
	assert.equal(passes(FULL_META, { pageCountMax: 6 }), false);
	assert.equal(passes(FULL_META, { pageCountMin: 2, pageCountMax: 9 }), true);
});

test('XSB filters: page type, ruling pattern and orientation', () => {
	assert.equal(passes(FULL_META, { pageType: 'dots' }), true);
	assert.equal(passes(FULL_META, { pageType: 'lines' }), false);
	assert.equal(passes(FULL_META, { pageType: 'any' }), true);
	assert.equal(passes({ page_type: 'seyes' }, { pageType: 'template' }), true);
	assert.equal(passes(FULL_META, { pageType: 'template' }), false);
	assert.equal(passes({}, { pageType: 'none' }), false);

	assert.equal(passes(FULL_META, { gridPattern: 'dots' }), true);
	assert.equal(passes({ grid: { pattern: 'seyes' } }, { gridPattern: 'template' }), true);
	assert.equal(passes({}, { gridPattern: 'none' }), true);

	assert.equal(passes(FULL_META, { orientation: 'landscape' }), true);
	assert.equal(passes(FULL_META, { orientation: 'portrait' }), false);
	assert.equal(passes({}, { orientation: 'portrait' }), true);
});

test('XSB filters: page size, custom sides', () => {
	assert.equal(passes(FULL_META, { pageSize: 'A5' }), true);
	assert.equal(passes(FULL_META, { pageSize: 'A4' }), false);
	assert.equal(passes(FULL_META, { pageSize: 'other' }), false);
	assert.equal(passes({ page_size: 'TABLOID' }, { pageSize: 'other' }), true);

	assert.equal(passes(FULL_META, { customPageSize: 'custom' }), true);
	assert.equal(passes({}, { customPageSize: 'custom' }), false);
	assert.equal(passes({}, { customPageSize: 'standard' }), true);
	assert.equal(passes(FULL_META, { customWidthMmMin: 148.5 }), true);
	assert.equal(passes(FULL_META, { customWidthMmMin: 149 }), false);
	assert.equal(passes(FULL_META, { customHeightMmMax: 210 }), false);
	assert.equal(passes(FULL_META, { customHeightMmMax: 211 }), true);
});

test('XSB filters: paper colour set or not', () => {
	assert.equal(passes(FULL_META, { paperColor: 'set' }), true);
	assert.equal(passes(FULL_META, { paperColor: 'unset' }), false);
	assert.equal(passes({}, { paperColor: 'unset' }), true);
	assert.equal(passes({}, { paperColor: 'set' }), false);
});

test('XSB filters: pen presence, tools, pencil and translucent ink', () => {
	assert.equal(passes(FULL_META, { penPresence: 'with' }), true);
	assert.equal(passes(FULL_META, { penPresence: 'without' }), false);
	assert.equal(passes({}, { penPresence: 'without' }), true);

	assert.equal(passes(FULL_META, { penTools: ['pencil'] }), true);
	assert.equal(passes(FULL_META, { penTools: ['eraser'] }), false);
	assert.equal(passes(FULL_META, { penTools: ['calligraphy', 'pencil'] }), true);
	assert.equal(passes({}, { penTools: ['pen'] }), false);

	assert.equal(passes(FULL_META, { penPencil: 'has' }), true);
	assert.equal(passes({ pens: [{ tool: 'pen' }] }, { penPencil: 'has' }), false);
	assert.equal(passes({ pens: [{ tool: 'pen' }] }, { penPencil: 'none' }), true);
	assert.equal(passes(FULL_META, { penPencil: 'none' }), false);

	assert.equal(passes(FULL_META, { penOpacity: 'on' }), true);
	assert.equal(passes({ pens: [{ tool: 'pen' }] }, { penOpacity: 'on' }), false);
	assert.equal(passes({ pens: [{ tool: 'pen' }] }, { penOpacity: 'off' }), true);
});

test('XSB filters: globals, app version, schema and extensions', () => {
	assert.equal(passes(FULL_META, { theme: 'dark' }), true);
	assert.equal(passes(FULL_META, { theme: 'light' }), false);
	assert.equal(passes({}, { theme: 'system' }), true);

	assert.equal(passes(FULL_META, { fingerDraws: 'on' }), true);
	assert.equal(passes(FULL_META, { fingerDraws: 'off' }), false);
	assert.equal(passes({}, { detectShapes: 'on' }), true);
	assert.equal(passes(FULL_META, { detectShapes: 'off' }), true);

	assert.equal(passes(FULL_META, { appVersionContains: '1.2' }), true);
	assert.equal(passes(FULL_META, { appVersionContains: '9.9' }), false);
	assert.equal(passes({}, { appVersionContains: '' }), true);

	assert.equal(passes(FULL_META, { formatVersionMin: 1 }), true);
	assert.equal(passes(FULL_META, { formatVersionMin: 2 }), false);
	assert.equal(passes({}, { formatVersionMin: 0 }), true);

	assert.equal(passes(FULL_META, { hasExtensions: 'set' }), true);
	assert.equal(passes({}, { hasExtensions: 'set' }), false);
	assert.equal(passes({}, { hasExtensions: 'unset' }), true);
});

test('XSB filters: a combination across records', () => {
	const notes = [
		{ type: 'note', title: 'Alpha', page_count: 3, page_type: 'lines' },
		{ type: 'note', title: 'Beta', page_count: 12, page_type: 'dots' },
		{ type: 'canvas', title: 'Gamma', page_count: 1, page_type: 'none' },
	];
	const matches = (spec) =>
		notes.filter((n) => passes(n, spec)).map((n) => n.title);

	assert.deepEqual(matches({ types: ['note'], pageCountMin: 5 }), ['Beta']);
	assert.deepEqual(matches({ types: ['note', 'canvas'], pageType: 'lines' }), ['Alpha']);
	assert.deepEqual(matches({ titleContains: 'a', types: ['note'] }), ['Alpha', 'Beta']);
	assert.deepEqual(matches({ pageType: 'template' }), []);
});

// --- tampering, wrong key, wrong stream ---

test('XSB read: a tampered entry fails its tag', async () => {
	const identity = await generateIdentity();
	const intact = await buildXsb({ metadata: FULL_META, keyPair: identity });
	assert.ok(intact.equals(await readXsbBundle(intact, identityHex(identity)).then(() => intact)));

	const tampered = await buildXsb({
		metadata: FULL_META,
		keyPair: identity,
		tamper: (archive) => {
			// one flipped byte inside meta.bin's ciphertext, repacked as a valid zip
			const entries = require('../dist/lib/zip').unzip(archive);
			const meta = entries.get(ENTRY_META);
			meta[meta.length - 20] ^= 0x01;
			return zip([
				{ name: ENTRY_HEADER, data: entries.get(ENTRY_HEADER) },
				{ name: ENTRY_META, data: meta },
				{ name: ENTRY_BODY, data: entries.get(ENTRY_BODY) },
			]);
		},
	});
	await assert.rejects(
		readXsbBundle(tampered, identityHex(identity)),
		(err) =>
			err instanceof XsbError &&
			err.code === 'XSB_AUTH_FAILED' &&
			/meta\.bin did not authenticate/.test(err.message),
	);
});

test('XSB read: a wrong identity key fails, naming the credential field', async () => {
	const identity = await generateIdentity();
	const stranger = await generateIdentity();
	const file = await buildXsb({ metadata: FULL_META, keyPair: identity });

	await assert.rejects(
		readXsbBundle(file, identityHex(stranger)),
		(err) =>
			err instanceof XsbError &&
			err.code === 'XSB_AUTH_FAILED' &&
			/xsbIdentityKey/.test(err.hint ?? ''),
	);
});

test('XSB read: meta.bin sealed under the body key cannot be replayed as metadata', async () => {
	const identity = await generateIdentity();
	const swapped = await buildXsb({ metadata: FULL_META, keyPair: identity, swapLabels: true });
	await assert.rejects(
		readXsbBundle(swapped, identityHex(identity)),
		(err) => err instanceof XsbError && err.code === 'XSB_AUTH_FAILED',
	);
});

test('XSB read: a missing or unusable identity key is an actionable error', async () => {
	const identity = await generateIdentity();
	const file = await buildXsb({ metadata: FULL_META, keyPair: identity });

	assert.throws(
		() => parseIdentityKey(''),
		(err) =>
			err instanceof XsbError &&
			err.code === 'XSB_NO_KEY' &&
			/xSaber \.xsb Identity Key/.test(err.hint ?? ''),
	);
	assert.throws(
		() => parseIdentityKey('not-hex!'),
		(err) => err instanceof XsbError && err.code === 'XSB_BAD_KEY',
	);
	assert.throws(
		() => parseIdentityKey('abcd'),
		(err) => err instanceof XsbError && err.code === 'XSB_BAD_KEY' && /2400 bytes/.test(err.message),
	);

	await assert.rejects(
		readXsbBundle(file, ''),
		(err) => err instanceof XsbError && err.code === 'XSB_NO_KEY',
	);
});

test('XSB read: a truncated stream is reported as truncated', async () => {
	const identity = await generateIdentity();
	const file = await buildXsb({
		metadata: FULL_META,
		keyPair: identity,
		tamper: (archive) => {
			const entries = require('../dist/lib/zip').unzip(archive);
			const meta = entries.get(ENTRY_META).subarray(0, 24); // nonce + a sliver
			return zip([
				{ name: ENTRY_HEADER, data: entries.get(ENTRY_HEADER) },
				{ name: ENTRY_META, data: meta },
				{ name: ENTRY_BODY, data: entries.get(ENTRY_BODY) },
			]);
		},
	});
	await assert.rejects(
		readXsbBundle(file, identityHex(identity)),
		(err) => err instanceof XsbError && err.code === 'XSB_TRUNCATED',
	);
});

// --- the emitted item, and the node/credential surface ---

test('XSB describe: the item a listing emits, metadata flattened and whole', () => {
	const meta = parseXsbMetadata(Buffer.from(JSON.stringify(FULL_META), 'utf8'));
	const item = describeXsbFile(
		{
			path: 'Saber/School/Math.xsb',
			localPath: '/School/Math.xsb',
			folder: '/School',
			name: 'Math.xsb',
			stem: 'Math',
			size: 4096,
			lastModified: new Date('2026-01-02T10:20:30.000Z'),
		},
		meta,
	);
	assert.equal(item.path, 'Saber/School/Math.xsb');
	assert.equal(item.name, 'Math.xsb');
	assert.equal(item.type, 'canvas');
	assert.equal(item.title, 'Urlaub 2026');
	assert.equal(item.created, 1767225600000);
	assert.equal(item.createdIso, '2026-01-01T00:00:00.000Z');
	assert.equal(item.sizeBytes, 12345);
	assert.equal(item.pageCount, 7);
	assert.equal(item.pageSize, 'A5');
	assert.equal(item.orientation, 'landscape');
	assert.equal(item.pageType, 'dots');
	assert.deepEqual(item.globals, { theme: 'dark', fingerDraws: true, detectShapes: false });
	assert.equal(item.pens.length, 2);
	assert.equal(item.remoteSize, 4096);
	assert.equal(item.remoteLastModified, '2026-01-02T10:20:30.000Z');
	assert.deepEqual(item.metadata, meta);
	// a not-recorded timestamp stays null, not 1970
	assert.equal(describeXsbFile({}, parseXsbMetadata(Buffer.from('{}', 'utf8'))).createdIso, null);
});

test('XSB node surface: the three .xsb operations and the identity key credential', () => {
	const { Xsaber } = require('../dist/nodes/XSaber/Xsaber.node');
	const node = new Xsaber();
	const props = node.description.properties;

	const scopes = props.find((p) => p.name === 'scope');
	const values = scopes.options.map((o) => o.value);
	for (const op of ['xsbList', 'xsbFilter', 'xsbGet']) {
		assert.ok(values.includes(op), `scope is missing ${op}`);
	}

	// the legacy Output Format is out of the picture for the .xsb operations
	const outputFormat = props.find((p) => p.name === 'outputFormat');
	assert.deepEqual(outputFormat.displayOptions.hide.scope, ['xsbList', 'xsbFilter', 'xsbGet']);

	// the folder picker serves the listing scopes too
	const folderPath = props.find((p) => p.name === 'folderPath');
	assert.deepEqual(folderPath.displayOptions.show.scope, ['folder', 'xsbList', 'xsbFilter']);

	// the Get operation picks a file, the Filter operation picks its filters
	assert.ok(props.find((p) => p.name === 'xsbFilePath'));
	assert.ok(props.find((p) => p.name === 'xsbFilters'));

	const { xsaberApi } = require('../dist/credentials/xsaberApi.credentials');
	const credential = new xsaberApi();
	const identityKey = credential.properties.find((p) => p.name === 'xsbIdentityKey');
	assert.ok(identityKey, 'the xsaberApi credential has no xsbIdentityKey field');
	assert.equal(identityKey.required, false);
	assert.match(identityKey.hint, /xsb_identity\.kem/);
});
// --- rendering a .xsb body in the selected output format ---

const TINY_PNG = Buffer.from(
	'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==',
	'base64',
);

function xnoteBody() {
	const manifest = {
		format: 'xnote',
		version: 1,
		writer: 67,
		dpi: 150,
		has_pdf: false,
		pages: [
			{
				width: 400,
				height: 600,
				items: [
					{
						kind: 'stroke',
						tool: 'pen',
						config: {
							base_width: 4,
							pressure_enabled: true,
							pressure_min_factor: 0.4,
							rgba: [10, 20, 30, 255],
						},
						samples: [
							[20, 20, 0.5],
							[100, 80, 0.8],
							[200, 120, 0.5],
						],
					},
					{
						kind: 'shape',
						shape: 'rectangle',
						start: [250, 40],
						end: [350, 140],
						stroke_rgba: [255, 0, 0, 255],
						stroke_width: 3,
						fill_rgba: [255, 255, 0, 128],
					},
					{
						kind: 'text',
						pos: [30, 200],
						width: 200,
						text: 'Hello world',
						rgba: [0, 0, 0, 255],
						point_size: 13,
					},
					{
						kind: 'image',
						asset: 'assets/image-000.png',
						rect: [30, 300, 64, 64],
						src_w: 1,
						src_h: 1,
					},
				],
			},
		],
	};
	return zip([
		{ name: 'manifest.json', data: Buffer.from(JSON.stringify(manifest), 'utf8') },
		{ name: 'assets/image-000.png', data: TINY_PNG },
	]);
}

test('XSB render: a readable .xnote body becomes PNG, PDF and SBA instead of a raw bundle', async () => {
	const identity = await generateIdentity();
	const file = await buildXsb({
		metadata: { ...FULL_META, type: 'note', page_count: 1 },
		body: xnoteBody(),
		keyPair: identity,
	});
	const bundle = await readXsbBundle(file, identityHex(identity));
	const doc = parseXnbBody(bundle.body);
	assert.equal(doc.format, 'xnote');
	assert.equal(doc.pages.length, 1);

	const renders = buildXnbPageRenders(doc, { paperColor: [250, 248, 240, 255] });
	assert.equal(renders.length, 1);
	assert.equal(renders[0].width, 400);
	assert.ok(renders[0].primitives.some((p) => p.kind === 'image'));
	assert.ok(renders[0].primitives.filter((p) => p.kind === 'path').length >= 3);
	assert.ok(renders[0].primitives.some((p) => p.kind === 'text' && p.text.includes('Hello')));

	const png = renderPageRenderPng(renders[0], { maxPixels: 800 });
	assert.equal(png.png.subarray(0, 8).toString('hex'), '89504e470d0a1a0a');
	assert.equal(png.width, 533);
	assert.equal(png.height, 800);

	const pdf = await exportPageRendersToPdf(renders, { title: 'Test' });
	assert.equal(pdf.subarray(0, 5).toString(), '%PDF-');

	const { note, assets } = xnbToSaberNote(doc);
	const sba = exportNoteToSba(note, { assets });
	assert.ok(unzip(sba).has('main.sbn2'));
});

test('XSB render: an .xcanvas body renders as one page, and unknown bodies fall back', () => {
	const canvas = {
		format: 'xcanvas',
		version: 1,
		dpi: 150,
		background: { pattern: 'grid', pattern_color: [150, 150, 150, 128], spacing: 64 },
		items: [
			{
				kind: 'stroke',
				tool: 'pen',
				config: { base_width: 3, rgba: [0, 0, 0, 255] },
				samples: [
					[-100, -50, 0.5],
					[50, 80, 0.5],
				],
			},
		],
	};
	const doc = parseXnbBody(zip([{ name: 'manifest.json', data: Buffer.from(JSON.stringify(canvas)) }]));
	assert.equal(doc.format, 'xcanvas');
	assert.equal(doc.pages.length, 1);
	const renders = buildXnbPageRenders(doc);
	assert.equal(renders.length, 1);
	assert.ok(renders[0].width >= 200 && renders[0].height >= 200);
	const png = renderPageRenderPng(renders[0], { maxPixels: 512 });
	assert.equal(png.png.subarray(0, 8).toString('hex'), '89504e470d0a1a0a');

	assert.equal(parseXnbBody(Buffer.from('not a zip')), null);
	assert.equal(
		parseXnbBody(zip([{ name: 'manifest.json', data: Buffer.from('{"format":"book"}') }])),
		null,
	);
});

test('XSB filters: 0 in a maximum field means no constraint (n8n collection defaults)', () => {
	assert.equal(
		passes(FULL_META, {
			sizeBytesMin: 0,
			sizeBytesMax: 0,
			pageCountMin: 0,
			pageCountMax: 0,
			customWidthMmMin: 0,
			customWidthMmMax: 0,
			customHeightMmMin: 0,
			customHeightMmMax: 0,
			formatVersionMin: 0,
		}),
		true,
	);
});

test('XSB listing: an explicitly selected Archived folder yields its xsb files', async () => {
	const http = require('node:http');
	const { XsbClient } = require('../dist/lib/xsb/client');
	const davPrefix = '/remote.php/dav/files/u/';
	const dirs = new Set(['', 'Archive', 'Archive/Archived', 'Archive/Archived/Sub', 'Archive/Archived/Archived']);
	const files = new Map([
		['Archive/Archived/note.xsb', Buffer.from('1234')],
		['Archive/Archived/Sub/deep.xsb', Buffer.from('12345')],
		['Archive/Archived/Archived/hidden.xsb', Buffer.from('123456')],
	]);
	const server = http.createServer((req, res) => {
		const pathname = decodeURIComponent(new URL(req.url, 'http://localhost').pathname);
		const rel = pathname.slice(davPrefix.length).replace(/\/+$/, '');
		if (req.method !== 'PROPFIND' || !dirs.has(rel)) {
			res.writeHead(404);
			res.end();
			return;
		}
		const parentOf = (p) => (p.includes('/') ? p.slice(0, p.lastIndexOf('/')) : '');
		const responses = [
			`<d:response><d:href>${davPrefix}${rel ? `${rel}/` : ''}</d:href><d:propstat><d:prop><d:resourcetype><d:collection/></d:resourcetype></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>`,
		];
		for (const d of dirs) {
			if (d === '' || d === rel || parentOf(d) !== rel) continue;
			responses.push(
				`<d:response><d:href>${davPrefix}${d}/</d:href><d:propstat><d:prop><d:resourcetype><d:collection/></d:resourcetype></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>`,
			);
		}
		for (const [p, buf] of files) {
			if (parentOf(p) !== rel) continue;
			responses.push(
				`<d:response><d:href>${davPrefix}${p}</d:href><d:propstat><d:prop><d:resourcetype/><d:getcontentlength>${buf.length}</d:getcontentlength></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>`,
			);
		}
		res.writeHead(207, { 'Content-Type': 'application/xml' });
		res.end(`<?xml version="1.0"?><d:multistatus xmlns:d="DAV:">${responses.join('')}</d:multistatus>`);
	});
	await new Promise((r) => server.listen(0, '127.0.0.1', r));
	try {
		const client = new XsbClient({
			baseUrl: `http://127.0.0.1:${server.address().port}`,
			username: 'u',
			password: 'p',
		});
		const listed = await client.listXsbFiles({
			folderPath: '/Archive/Archived',
			recursive: true,
			includeArchived: false,
		});
		assert.deepEqual(
			listed.map((f) => f.path),
			['Archive/Archived/note.xsb', 'Archive/Archived/Sub/deep.xsb'],
		);
	} finally {
		await new Promise((r) => server.close(r));
	}
});
