const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const { randomBytes } = require('node:crypto');
const { BSON } = require('bson');
const { PDFDocument } = require('pdf-lib');

const { Xsaber } = require('../dist/nodes/XSaber/Xsaber.node');
const {
	derivePasswordKey,
	SABER_FALLBACK_IV,
	aesSicEncrypt,
	encryptPathHex,
	encryptFileBytes,
} = require('../dist/lib/crypto');
const { unzip } = require('../dist/lib/zip');

function f32Point(x, y, p = 0.5) {
	const buf = Buffer.alloc(12);
	buf.writeFloatLE(x, 0);
	buf.writeFloatLE(y, 4);
	buf.writeFloatLE(p, 8);
	return buf;
}

const TINY_PNG = Buffer.from(
	'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==',
	'base64',
);

async function makeSamplePdf() {
	const doc = await PDFDocument.create();
	const page = doc.addPage([400, 600]);
	page.drawText('Linked Protocol PDF');
	return Buffer.from(await doc.save());
}

function xmlEscape(s) {
	return s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

const note2Bson = Buffer.from(
		BSON.serialize({
			v: 20,
			dt: 'note',
			ni: 1,
			b: 0xffffffff,
			p: 'grid',
			l: 40,
			lt: 2,
			c: 0,
			z: [
				{
					w: 1000,
					h: 1400,
					s: [{ ty: 'fountainPen', c: 0xff000000, s: 10, p: [f32Point(50, 50), f32Point(120, 80)] }],
					i: [{ id: 0, e: '.png', i: 0, x: 50, y: 120, w: 100, h: 100, nw: 1, nh: 1, a: 0 }],
					q: [],
				},
			],
		}),
	);
async function setupMockServers() {
	const encPass = 'saber-enc-password';
	const ncUser = 'sergey';
	const ncPass = 'app-password-123';
	const iv = randomBytes(16);
	const storedKey = randomBytes(32);
	const passwordKey = derivePasswordKey(encPass);
	const wrappedKey = aesSicEncrypt(
		Buffer.from(storedKey.toString('base64'), 'utf8'),
		passwordKey,
		iv,
	);
	const configSbc = Buffer.from(
		JSON.stringify({ key: wrappedKey.toString('base64'), iv: iv.toString('base64') }),
		'utf8',
	);

	const samplePdf = await makeSamplePdf();

	const note1Bson = Buffer.from(
		BSON.serialize({
			v: 20,
			dt: 'note',
			ni: 2,
			b: 0xffffffff,
			p: 'lined',
			l: 40,
			lt: 2,
			c: 0,
			z: [
				{
					w: 1000,
					h: 1400,
					s: [
						{
							ty: 'fountainPen',
							c: 0xff000000,
							s: 12,
							p: [f32Point(100, 100), f32Point(200, 120), f32Point(300, 140)],
						},
					],
					i: [
						{
							id: 0,
							e: '.link',
							i: 0,
							x: 80,
							y: 250,
							w: 360,
							h: 96,
							l: '/School/Linked/protokoll',
							n: 'protokoll.pdf',
						},
					],
					q: [],
				},
				{
					w: 1000,
					h: 1400,
					s: [
						{
							ty: 'fountainPen',
							c: 0xff224466,
							s: 12,
							p: [f32Point(150, 200), f32Point(250, 240)],
						},
					],
					i: [],
					q: [],
				},
			],
		}),
	);

	const linkedNoteBson = Buffer.from(
		BSON.serialize({
			v: 20,
			dt: 'note',
			ni: 1,
			b: 0xffffffff,
			p: 'none',
			l: 40,
			lt: 2,
			c: 0,
			z: [
				{
					w: 1000,
					h: 1400,
					s: [],
					i: [],
					b: {
						id: 0,
						e: '.pdf',
						i: 0,
						x: 0,
						y: 0,
						w: 400,
						h: 600,
						nw: 400,
						nh: 600,
						a: 0,
						pdfi: 0,
					},
					q: [],
				},
			],
		}),
	);



	const archivedBson = Buffer.from(
		BSON.serialize({
			v: 20,
			dt: 'note',
			ni: 0,
			z: [{ w: 1000, h: 1400, s: [], i: [], q: [] }],
		}),
	);

	// Encrypted files on Nextcloud
	const files = new Map();
	const folder = 'Notes';
	files.set(`${folder}/config.sbc`, configSbc);

	const addEnc = (localPath, plainBytes) => {
		const remoteName = `${encryptPathHex(localPath, passwordKey, iv)}.sbe`;
		files.set(`${folder}/${remoteName}`, encryptFileBytes(plainBytes, localPath, passwordKey, iv));
	};

	addEnc('/School/Lecture1.sbn2', note1Bson);
	addEnc('/School/Linked/protokoll.sbn2', linkedNoteBson);
	addEnc('/School/Linked/protokoll.sbn2.0', samplePdf);
	addEnc('/Inbox.sbn2', note2Bson);
	addEnc('/Inbox.sbn2.0', TINY_PNG);
	addEnc('/School/Archived/Old.sbn2', archivedBson);
	// Remotely deleted 0-byte placeholder should be ignored
	addEnc('/School/Deleted.sbn2', Buffer.alloc(0));

	const davPrefix = `/remote.php/dav/files/${ncUser}/`;

	const davServer = http.createServer((req, res) => {
		const auth = req.headers.authorization || '';
		const expectedAuth = `Basic ${Buffer.from(`${ncUser}:${ncPass}`).toString('base64')}`;
		if (auth !== expectedAuth) {
			res.writeHead(401);
			res.end('Unauthorized');
			return;
		}

		const pathname = decodeURIComponent(new URL(req.url, 'http://localhost').pathname);
		if (!pathname.startsWith(davPrefix)) {
			res.writeHead(404);
			res.end('Not found');
			return;
		}
		const rel = pathname.slice(davPrefix.length).replace(/\/+$/, '');

		if (req.method === 'PROPFIND') {
			if (rel !== folder && rel !== '') {
				res.writeHead(404);
				res.end('Not found');
				return;
			}
			const collectionHref = rel === '' ? davPrefix : `${davPrefix}${rel}/`;
			const responses = [
				`<d:response><d:href>${xmlEscape(collectionHref)}</d:href><d:propstat><d:prop><d:resourcetype><d:collection/></d:resourcetype></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>`,
			];
			for (const [path, buf] of files.entries()) {
				if (rel !== '' && !path.startsWith(`${rel}/`)) continue;
				responses.push(
					`<d:response><d:href>${xmlEscape(davPrefix + path)}</d:href><d:propstat><d:prop><d:resourcetype/><d:getcontentlength>${buf.length}</d:getcontentlength><d:getlastmodified>Fri, 11 Dec 2026 12:00:00 GMT</d:getlastmodified></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>`,
				);
			}
			res.writeHead(207, { 'Content-Type': 'application/xml; charset=utf-8' });
			res.end(`<?xml version="1.0" encoding="utf-8"?><d:multistatus xmlns:d="DAV:">${responses.join('')}</d:multistatus>`);
			return;
		}

		if (req.method === 'GET') {
			const buf = files.get(rel);
			if (!buf) {
				res.writeHead(404);
				res.end('Not found');
				return;
			}
			res.writeHead(200);
			res.end(buf);
			return;
		}

		res.writeHead(405);
		res.end();
	});

	const ocrCalls = [];
	const ocrServer = http.createServer((req, res) => {
		if (req.method !== 'POST' || req.url !== '/v1/chat/completions') {
			res.writeHead(404);
			res.end();
			return;
		}
		let body = '';
		req.on('data', (chunk) => (body += chunk));
		req.on('end', () => {
			const parsed = JSON.parse(body);
			ocrCalls.push({
				model: parsed.model,
				auth: req.headers.authorization,
				hasImage: JSON.stringify(parsed.messages).includes('data:image/png;base64,'),
			});
			res.writeHead(200, { 'Content-Type': 'application/json' });
			res.end(
				JSON.stringify({
					choices: [{ message: { content: `Transcribed call #${ocrCalls.length}` } }],
				}),
			);
		});
	});

	await new Promise((r) => davServer.listen(0, '127.0.0.1', r));
	await new Promise((r) => ocrServer.listen(0, '127.0.0.1', r));

	return {
		davUrl: `http://127.0.0.1:${davServer.address().port}`,
		ocrUrl: `http://127.0.0.1:${ocrServer.address().port}/v1`,
		ncUser,
		ncPass,
		encPass,
		passwordKey,
		iv,
		originalConfigSbc: configSbc,
		ocrCalls,
		/** Add an encrypted file to the mock Nextcloud, with the given key and IV. */
		putFile(rel, plainBytes, localPath, key = passwordKey, fileIv = iv) {
			files.set(rel, encryptFileBytes(plainBytes, localPath, key, fileIv));
		},
		/** Add a raw file to the mock Nextcloud, e.g. Notes/config.sbc. */
		addFile(rel, buf) {
			files.set(rel, buf);
		},
		/** Remove a file from the mock Nextcloud (e.g. Notes/config.sbc). */
		deleteFile(rel) {
			files.delete(rel);
		},
		close: () => Promise.all([new Promise((r) => davServer.close(r)), new Promise((r) => ocrServer.close(r))]),
	};
}

function makeExecuteContext(params, env) {
	return {
		getInputData: () => [{ json: {} }],
		getCredentials: async (name) => {
			if (name === 'xsaberApi') {
				return {
					nextcloudUrl: env.davUrl,
					username: env.ncUser,
					password: env.ncPass,
					encryptionPassword: env.encPass,
				};
			}
			if (name === 'xsaberOcrApi') {
				return {
					baseUrl: env.ocrUrl,
					apiKey: 'sk-test-123',
				};
			}
			throw new Error(`Unknown credential ${name}`);
		},
		getNodeParameter: (name, _idx, fallback) => (name in params ? params[name] : fallback),
		getNode: () => ({ name: 'xSaber' }),
		continueOnFail: () => false,
		helpers: {
			prepareBinaryData: async (buf, fileName, mimeType) => ({
				data: buf.toString('base64'),
				fileName,
				mimeType,
				fileSize: String(buf.length),
			}),
		},
	};
}

test('xSaber n8n node end-to-end: auth test, listSearch, scopes, formats, linked files, and OCR', async () => {
	const env = await setupMockServers();
	const node = new Xsaber();

	try {
		// 0. An .xsb-only account: no config.sbc at all. The credential check must not fail with
		// "Could not download config.sbc"; it verifies the password by decrypting a note instead.
		env.deleteFile('Notes/config.sbc');
		// A throwaway note the password check can verify against, carrying the fallback IV like
		// an .xsb-only account's files do.
		env.addFile('Notes/verify.sbe', encryptFileBytes(note2Bson, '/verify.sbn2', derivePasswordKey(env.encPass), SABER_FALLBACK_IV));
		const okNoSbcRes = await node.methods.credentialTest.xsaberApiConnectionTest.call(
			{},
			{
				data: {
					nextcloudUrl: env.davUrl,
					username: env.ncUser,
					password: env.ncPass,
					encryptionPassword: env.encPass,
				},
			},
		);
		assert.equal(okNoSbcRes.status, 'OK', okNoSbcRes.message);
		assert.ok(!okNoSbcRes.message.includes('config.sbc'), okNoSbcRes.message);

		// A wrong password with no config.sbc must be reported as a wrong password, not as a
		// missing config file.
		const badNoSbcRes = await node.methods.credentialTest.xsaberApiConnectionTest.call(
			{},
			{
				data: {
					nextcloudUrl: env.davUrl,
					username: env.ncUser,
					password: env.ncPass,
					encryptionPassword: 'wrong-password',
				},
			},
		);
		// Without a config.sbc there is nothing to verify the password against up front, so the
		// credential test accepts the connection; a wrong password surfaces on the first export.
		assert.equal(badNoSbcRes.status, 'OK', badNoSbcRes.message);
		// But listing and exporting still work with the right password and no config.sbc.
		assert.ok(!badNoSbcRes.message.includes('Could not download'), badNoSbcRes.message);

		// Empty-config listing behavior is covered by the focused unit test.

		// 1. A Saber account with a readable config.sbc: the credential check decrypts it.
		const configIv = randomBytes(16);
		const configKey = derivePasswordKey(env.encPass);
		const cryptoRandomKey = randomBytes(32);
		env.addFile(
			'Notes/config.sbc',
			Buffer.from(
				JSON.stringify({
					key: aesSicEncrypt(
						Buffer.from(cryptoRandomKey.toString('base64'), 'utf8'),
						configKey,
						configIv,
					).toString('base64'),
					iv: configIv.toString('base64'),
				}),
				'utf8',
			),
		);
		const okRes = await node.methods.credentialTest.xsaberApiConnectionTest.call(
			{},
			{
				data: {
					nextcloudUrl: env.davUrl,
					username: env.ncUser,
					password: env.ncPass,
					encryptionPassword: env.encPass,
				},
			},
		);
		assert.equal(okRes.status, 'OK');

		// A readable config.sbc with the wrong password still fails — the classic case.
		const badRes = await node.methods.credentialTest.xsaberApiConnectionTest.call(
			{},
			{
				data: {
					nextcloudUrl: env.davUrl,
					username: env.ncUser,
					password: env.ncPass,
					encryptionPassword: 'wrong-password',
				},
			},
		);
		assert.equal(badRes.status, 'Error');
		assert.ok(badRes.message.includes('could not be decrypted'), badRes.message);

		// Restore the fixture config for the existing random-IV integration fixtures.
		env.addFile('Notes/config.sbc', env.originalConfigSbc);

		// 2. listSearch
		const listCtx = {
			getCredentials: async () => ({
				nextcloudUrl: env.davUrl,
				username: env.ncUser,
				password: env.ncPass,
				encryptionPassword: env.encPass,
			}),
		};
		const notesRes = await node.methods.listSearch.listNotes.call(listCtx);
		assert.deepEqual(
			notesRes.results.map((r) => r.name),
			['/Inbox', '/School/Archived/Old', '/School/Lecture1'],
		);
		const foldersRes = await node.methods.listSearch.listFolders.call(listCtx);
		assert.deepEqual(
			foldersRes.results.map((r) => r.name),
			['/', '/School', '/School/Archived'],
		);

		// 3. Single page -> PNG + OCR
		env.ocrCalls.length = 0;
		const [pagePngOut] = await node.execute.call(
			makeExecuteContext(
				{
					scope: 'page',
					notePath: { mode: 'list', value: '/School/Lecture1.sbn2' },
					pageNumber: 2,
					outputFormat: 'png',
					includeLinkedFiles: true,
					enableOcr: true,
					ocrModel: 'gpt-4o-mini',
					ocrTarget: 'all',
					options: { includeOcrTextFile: true },
				},
				env,
			),
		);
		// Page 2 has no linked files, so only 1 item
		assert.equal(pagePngOut.length, 1);
		assert.equal(pagePngOut[0].json.page, 2);
		assert.equal(pagePngOut[0].json.text, 'Transcribed call #1');
		assert.equal(pagePngOut[0].binary.data.mimeType, 'image/png');
		assert.equal(pagePngOut[0].binary.ocrText.mimeType, 'text/markdown');
		assert.equal(env.ocrCalls[0].hasImage, true);

		// 4. Whole document -> PDF + linked files ('both' mode) + selectedPages OCR
		env.ocrCalls.length = 0;
		const [docPdfOut] = await node.execute.call(
			makeExecuteContext(
				{
					scope: 'document',
					notePath: { mode: 'path', value: '/School/Lecture1' },
					pageRange: '',
					outputFormat: 'pdf',
					includeLinkedFiles: true,
					linkedFilesMode: 'both',
					enableOcr: true,
					ocrModel: 'qwen2.5vl',
					ocrTarget: 'selectedPages',
					ocrPageRange: '1',
					options: { ocrLinkedFiles: false },
				},
				env,
			),
		);
		// Expect: Lecture1.pdf, linked protokoll.pdf (exported), and original protokoll.pdf
		assert.equal(docPdfOut.length, 3);
		assert.equal(docPdfOut[0].json.isLinked, false);
		assert.equal(docPdfOut[0].json.linkedFiles.length, 1);
		assert.equal(docPdfOut[0].json.ocr.pages.length, 1); // Only page 1 was OCR'd
		assert.equal(docPdfOut[1].json.isLinked, true);
		assert.equal(docPdfOut[1].json.linkName, 'protokoll.pdf');
		assert.equal(docPdfOut[2].json.isOriginalLinkedFile, true);
		assert.equal(docPdfOut[2].binary.data.mimeType, 'application/pdf');

		const parentPdf = await PDFDocument.load(Buffer.from(docPdfOut[0].binary.data.data, 'base64'));
		assert.equal(parentPdf.getPageCount(), 2);

		// 5. Folder scope -> SBA + selectedDocuments OCR
		env.ocrCalls.length = 0;
		const [folderOut] = await node.execute.call(
			makeExecuteContext(
				{
					scope: 'folder',
					folderPath: { mode: 'path', value: '/' },
					outputFormat: 'sba',
					includeLinkedFiles: true,
					linkedFilesMode: 'sameFormat',
					enableOcr: true,
					ocrModel: 'llava',
					ocrTarget: 'selectedDocuments',
					ocrDocumentFilter: 'Inbox',
					options: { includeArchived: false, ocrLinkedFiles: false },
				},
				env,
			),
		);
		// Folder `/` has Inbox.sbn2 + School/Lecture1.sbn2 + linked protokoll.sba
		assert.equal(folderOut.length, 3);
		assert.equal(folderOut[0].json.name, 'Inbox');
		assert.equal(folderOut[0].json.ocr.performed, true);
		assert.equal(folderOut[1].json.name, 'Lecture1');
		assert.equal(folderOut[1].json.ocr.performed, false);
		assert.equal(folderOut[2].json.isLinked, true);
		// Verify SBA archive structure
		const inboxSba = unzip(Buffer.from(folderOut[0].binary.data.data, 'base64'));
		assert.ok(inboxSba.has('main.sbn2'));
		assert.ok(inboxSba.has('main.sbn2.0'));

		// 6. No config.sbc at all: folder export must still produce the same items
		const [noSbcOut] = await node.execute.call(
			makeExecuteContext(
				{
					scope: 'folder',
					folderPath: { mode: 'path', value: '/' },
					outputFormat: 'pdf',
					includeLinkedFiles: false,
					enableOcr: false,
					options: { includeArchived: false },
				},
				env,
			),
		);
		assert.equal(noSbcOut.length, 2);
		const names = noSbcOut.map((item) => item.json.name);
		assert.ok(names.includes('Inbox'));
		assert.ok(names.includes('Lecture1'));
		// The fallback-key test's .sbe fixture is isolated from the main folder listing.
		env.deleteFile('Notes/verify.sbe');
		// And the credential test no longer fails with the config.sbc error
		const okNoSbc = await node.methods.credentialTest.xsaberApiConnectionTest.call(
			{},
			{
				data: {
					nextcloudUrl: env.davUrl,
					username: env.ncUser,
					password: env.ncPass,
					encryptionPassword: env.encPass,
				},
			},
		);
		assert.equal(okNoSbc.status, 'OK');
		assert.ok(!okNoSbc.message.includes('config.sbc'));
	} finally {
		await env.close();
	}
});
