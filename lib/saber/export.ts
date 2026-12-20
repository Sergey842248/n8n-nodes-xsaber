/**
 * Exporters for Saber notes: PNG (per page), PDF (single or multi-page),
 * and SBA (Saber `.sba` ZIP archive).
 */
import { execFileSync } from 'child_process';
import { BSON } from 'bson';
import { Resvg } from '@resvg/resvg-js';
import {
	BlendMode,
	LineCapStyle,
	PDFDocument,
	PDFFont,
	PDFImage,
	PDFPage,
	StandardFonts,
	clip,
	endPath,
	popGraphicsState,
	pushGraphicsState,
	rectangle,
	rgb,
	rotateRadians,
	scale,
	translate,
} from 'pdf-lib';
import { zip, type ZipEntry } from '../zip';
import { allPages, isPageEmpty, type SaberNote } from './note';
import {
	buildPageRender,
	primitivesToSvg,
	type AssetMap,
	type PageRender,
	type PrimImage,
	type Rgba,
} from './render';

export const MAX_PNG_PIXELS = 4096;

/**
 * Parse a 1-based page selection like `"1, 3-5, 7"` into sorted unique 0-based
 * page indices. Empty input selects all pages `[0 .. totalPages - 1]`.
 */
export function parsePageSelection(spec: string | undefined, totalPages: number): number[] {
	if (totalPages <= 0) return [];
	const trimmed = (spec ?? '').trim();
	if (!trimmed) {
		return Array.from({ length: totalPages }, (_, i) => i);
	}

	const indices = new Set<number>();
	for (const part of trimmed.split(',')) {
		const token = part.trim();
		if (!token) continue;
		const rangeMatch = /^(\d+)\s*-\s*(\d+)$/.exec(token);
		if (rangeMatch) {
			const start = Number(rangeMatch[1]);
			const end = Number(rangeMatch[2]);
			if (start < 1 || end < 1 || start > end || end > totalPages) {
				throw new Error(
					`Invalid page range "${token}": document has ${totalPages} page(s).`,
				);
			}
			for (let p = start; p <= end; p++) indices.add(p - 1);
			continue;
		}
		if (/^\d+$/.test(token)) {
			const p = Number(token);
			if (p < 1 || p > totalPages) {
				throw new Error(
					`Page ${p} does not exist: document has ${totalPages} page(s).`,
				);
			}
			indices.add(p - 1);
			continue;
		}
		throw new Error(`Invalid page selection token "${token}". Expected e.g. "1, 3-5".`);
	}

	return [...indices].sort((a, b) => a - b);
}

/** Resolve the effective page indices, optionally trimming a trailing blank page. */
export function resolveExportPageIndices(
	note: SaberNote,
	options: { pageIndices?: number[]; skipEmptyTrailingPage?: boolean } = {},
): number[] {
	const pages = allPages(note);
	if (options.pageIndices) {
		return options.pageIndices.filter((i) => i >= 0 && i < pages.length);
	}
	const indices = pages.map((_, i) => i);
	if (options.skipEmptyTrailingPage && indices.length > 1 && isPageEmpty(pages[indices.length - 1])) {
		indices.pop();
	}
	return indices;
}

export interface PngExportOptions {
	assets?: AssetMap;
	externalPdfs?: Map<string, Buffer>;
	showPageIndicator?: boolean;
	maxPixels?: number;
}

export interface RenderedPng {
	png: Buffer;
	width: number;
	height: number;
}

/** Rasterize one page of a PDF buffer using `pdftoppm` when available on PATH. */
export function rasterizePdfPageToPng(
	pdfBytes: Buffer,
	pageIndex0: number,
	dpi = 150,
): Buffer | null {
	const page1 = Math.max(1, Math.floor(pageIndex0) + 1);
	try {
		return execFileSync(
			'pdftoppm',
			['-png', '-r', String(dpi), '-f', String(page1), '-l', String(page1), '-singlefile', '-'],
			{
				input: pdfBytes,
				maxBuffer: 64 * 1024 * 1024,
				stdio: ['pipe', 'pipe', 'pipe'],
			},
		);
	} catch {
		return null;
	}
}

function renderSvgBytesToPng(svg: string, targetWidthPx?: number): Buffer {
	const resvg = new Resvg(svg, {
		fitTo: targetWidthPx ? { mode: 'width', value: Math.max(1, Math.round(targetWidthPx)) } : { mode: 'original' },
		font: {
			loadSystemFonts: true,
			defaultFontFamily: 'sans-serif',
		},
		logLevel: 'off',
	});
	const rendered = resvg.render();
	return Buffer.from(rendered.asPng());
}

/** Render a single note page to a high-resolution PNG buffer. */
export function renderPagePng(
	note: SaberNote,
	pageIndex: number,
	options: PngExportOptions = {},
): RenderedPng {
	const render = buildPageRender(note, pageIndex, {
		assets: options.assets,
		externalPdfs: options.externalPdfs,
		showPageIndicator: options.showPageIndicator,
	});
	return renderPageRenderPng(render, options);
}

/** Render an already-built page display list to a high-resolution PNG buffer. */
export function renderPageRenderPng(
	render: PageRender,
	options: PngExportOptions = {},
): RenderedPng {
	const maxPixels = options.maxPixels && options.maxPixels > 0 ? options.maxPixels : MAX_PNG_PIXELS;
	const longestSide = Math.max(render.width, render.height, 1);
	const ratio = maxPixels / longestSide;
	const pixelWidth = Math.max(1, Math.round(render.width * ratio));
	const pixelHeight = Math.max(1, Math.round(render.height * ratio));

	const pdfCache = new Map<string, Buffer | null>();
	const svg = primitivesToSvg(render, {
		imageOverride: (img: PrimImage) => {
			if (img.mime !== 'application/pdf') return null;
			const pageIdx = img.pdfPage ?? 0;
			const key = `${img.data.length}:${img.data.subarray(0, 16).toString('hex')}:${pageIdx}`;
			if (!pdfCache.has(key)) {
				const dpi = Math.min(300, Math.max(96, Math.round(72 * ratio)));
				pdfCache.set(key, rasterizePdfPageToPng(img.data, pageIdx, dpi));
			}
			const png = pdfCache.get(key);
			return png ? { mime: 'image/png', data: png } : null;
		},
	});

	const png = renderSvgBytesToPng(svg, pixelWidth);
	return { png, width: pixelWidth, height: pixelHeight };
}

export interface PdfExportOptions {
	assets?: AssetMap;
	externalPdfs?: Map<string, Buffer>;
	pageIndices?: number[];
	skipEmptyTrailingPage?: boolean;
	showPageIndicator?: boolean;
	title?: string;
}

function toPdfColor(c: Rgba) {
	return rgb(c.r / 255, c.g / 255, c.b / 255);
}

/** Replace characters not supported by PDF StandardFonts WinAnsi encoding. */
function sanitizeWinAnsi(text: string): string {
	let out = '';
	for (const ch of text.replace(/☑/g, '[x]').replace(/☐/g, '[ ]')) {
		const code = ch.codePointAt(0) ?? 32;
		// Standard printable ASCII + Latin-1 + common WinAnsi punctuation (e.g. bullet • 0x2022)
		if (
			(code >= 0x20 && code <= 0x7e) ||
			(code >= 0xa0 && code <= 0xff) ||
			code === 0x2022 ||
			code === 0x2013 ||
			code === 0x2014 ||
			code === 0x2018 ||
			code === 0x2019 ||
			code === 0x201c ||
			code === 0x201d ||
			code === 0x2026 ||
			code === 0x20ac
		) {
			out += ch;
		} else {
			out += '?';
		}
	}
	return out;
}

/** Export selected pages (or all pages) of a Saber note as a PDF buffer. */
export async function exportNoteToPdf(
	note: SaberNote,
	options: PdfExportOptions = {},
): Promise<Buffer> {
	const indices = resolveExportPageIndices(note, {
		pageIndices: options.pageIndices,
		skipEmptyTrailingPage: options.skipEmptyTrailingPage,
	});
	const renders = indices.map((pageIndex) =>
		buildPageRender(note, pageIndex, {
			assets: options.assets,
			externalPdfs: options.externalPdfs,
			showPageIndicator: options.showPageIndicator,
		}),
	);
	return exportPageRendersToPdf(renders, options);
}

/** Export already-built page display lists as a PDF buffer. */
export async function exportPageRendersToPdf(
	renders: PageRender[],
	options: { title?: string } = {},
): Promise<Buffer> {
	const pdfDoc = await PDFDocument.create();
	if (options.title) pdfDoc.setTitle(options.title);
	pdfDoc.setCreator('n8n-nodes-xsaber');

	const fontCache = new Map<StandardFonts, PDFFont>();
	const getFont = async (bold?: boolean, italic?: boolean, mono?: boolean): Promise<PDFFont> => {
		let key: StandardFonts;
		if (mono) {
			key =
				bold && italic
					? StandardFonts.CourierBoldOblique
					: bold
						? StandardFonts.CourierBold
						: italic
							? StandardFonts.CourierOblique
							: StandardFonts.Courier;
		} else {
			key =
				bold && italic
					? StandardFonts.HelveticaBoldOblique
					: bold
						? StandardFonts.HelveticaBold
						: italic
							? StandardFonts.HelveticaOblique
							: StandardFonts.Helvetica;
		}
		let font = fontCache.get(key);
		if (!font) {
			font = await pdfDoc.embedFont(key);
			fontCache.set(key, font);
		}
		return font;
	};

	const rasterImageCache = new Map<Buffer, PDFImage>();
	const embedRasterImage = async (prim: PrimImage): Promise<PDFImage | null> => {
		const cached = rasterImageCache.get(prim.data);
		if (cached) return cached;
		try {
			let img: PDFImage;
			if (prim.mime === 'image/jpeg') {
				img = await pdfDoc.embedJpg(prim.data);
			} else if (prim.mime === 'image/png') {
				img = await pdfDoc.embedPng(prim.data);
			} else if (prim.mime === 'image/svg+xml') {
				const w = Math.max(1, Math.round(prim.naturalW || prim.w));
				const png = renderSvgBytesToPng(prim.data.toString('utf8'), w * 2);
				img = await pdfDoc.embedPng(png);
			} else {
				// Wrap WEBP/GIF/etc. in an SVG and rasterize to PNG via resvg
				const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="${Math.max(1, prim.naturalW)}" height="${Math.max(1, prim.naturalH)}"><image href="data:${prim.mime};base64,${prim.data.toString('base64')}" width="${Math.max(1, prim.naturalW)}" height="${Math.max(1, prim.naturalH)}"/></svg>`;
				const png = renderSvgBytesToPng(svg);
				img = await pdfDoc.embedPng(png);
			}
			rasterImageCache.set(prim.data, img);
			return img;
		} catch {
			return null;
		}
	};

	for (const render of renders) {
		const page: PDFPage = pdfDoc.addPage([render.width, render.height]);
		const pageHeight = render.height;

		for (const prim of render.primitives) {
			switch (prim.kind) {
				case 'rect': {
					page.drawRectangle({
						x: prim.x,
						y: pageHeight - prim.y - prim.h,
						width: prim.w,
						height: prim.h,
						color: toPdfColor(prim.fill),
						opacity: prim.fill.a / 255,
					});
					break;
				}
				case 'line': {
					page.drawLine({
						start: { x: prim.x1, y: pageHeight - prim.y1 },
						end: { x: prim.x2, y: pageHeight - prim.y2 },
						thickness: prim.strokeWidth,
						color: toPdfColor(prim.stroke),
						opacity: prim.stroke.a / 255,
						lineCap: LineCapStyle.Round,
					});
					break;
				}
				case 'path': {
					if (!prim.d) break;
					page.drawSvgPath(prim.d, {
						x: 0,
						y: pageHeight,
						scale: 1,
						color: prim.fill ? toPdfColor(prim.fill) : undefined,
						opacity: prim.fill ? (prim.fillOpacity ?? prim.fill.a / 255) : undefined,
						borderColor: prim.stroke ? toPdfColor(prim.stroke) : undefined,
						borderWidth: prim.stroke ? (prim.strokeWidth ?? 1) : undefined,
						borderOpacity: prim.stroke ? prim.stroke.a / 255 : undefined,
						borderLineCap: prim.stroke ? LineCapStyle.Round : undefined,
						blendMode: prim.blendMode === 'darken' ? BlendMode.Darken : undefined,
					});
					break;
				}
				case 'image': {
					const needClip = Boolean(prim.clip);
					const needXform = prim.rotation !== 0 || prim.flipX || prim.flipY;
					const cx = prim.x + prim.w / 2;
					const cyPdf = pageHeight - (prim.y + prim.h / 2);

					if (prim.mime === 'application/pdf') {
						try {
							const [embeddedPage] = await pdfDoc.embedPdf(prim.data, [prim.pdfPage ?? 0]);
							page.pushOperators(pushGraphicsState());
							if (needXform) {
								page.pushOperators(translate(cx, cyPdf));
								if (prim.rotation) page.pushOperators(rotateRadians(-prim.rotation));
								if (prim.flipX || prim.flipY) {
									page.pushOperators(scale(prim.flipX ? -1 : 1, prim.flipY ? -1 : 1));
								}
								page.pushOperators(translate(-cx, -cyPdf));
							}
							if (needClip && prim.clip) {
								const sx = prim.naturalW > 0 ? prim.w / prim.naturalW : 1;
								const sy = prim.naturalH > 0 ? prim.h / prim.naturalH : 1;
								const vx = prim.x + prim.clip.x * sx;
								const vh = prim.clip.h * sy;
								const vyPdf = pageHeight - (prim.y + prim.clip.y * sy + vh);
								page.pushOperators(rectangle(vx, vyPdf, prim.clip.w * sx, vh), clip(), endPath());
							}
							page.drawPage(embeddedPage, {
								x: prim.x,
								y: pageHeight - (prim.y + prim.h),
								width: prim.w,
								height: prim.h,
								opacity: prim.opacity,
							});
							page.pushOperators(popGraphicsState());
						} catch {
							// Ignore corrupt PDF embed so the rest of the page still exports
						}
						break;
					}

					const embedded = await embedRasterImage(prim);
					if (!embedded) break;

					page.pushOperators(pushGraphicsState());
					if (needXform) {
						page.pushOperators(translate(cx, cyPdf));
						if (prim.rotation) page.pushOperators(rotateRadians(-prim.rotation));
						if (prim.flipX || prim.flipY) {
							page.pushOperators(scale(prim.flipX ? -1 : 1, prim.flipY ? -1 : 1));
						}
						page.pushOperators(translate(-cx, -cyPdf));
					}
					if (needClip && prim.clip) {
						const sx = prim.naturalW > 0 ? prim.w / prim.naturalW : 1;
						const sy = prim.naturalH > 0 ? prim.h / prim.naturalH : 1;
						const vx = prim.x + prim.clip.x * sx;
						const vh = prim.clip.h * sy;
						const vyPdf = pageHeight - (prim.y + prim.clip.y * sy + vh);
						page.pushOperators(rectangle(vx, vyPdf, prim.clip.w * sx, vh), clip(), endPath());
					}
					page.drawImage(embedded, {
						x: prim.x,
						y: pageHeight - (prim.y + prim.h),
						width: prim.w,
						height: prim.h,
						opacity: prim.opacity,
					});
					page.pushOperators(popGraphicsState());
					break;
				}
				case 'text': {
					const font = await getFont(prim.bold, prim.italic, prim.mono);
					const safe = sanitizeWinAnsi(prim.text);
					if (!safe) break;
					const textWidth = font.widthOfTextAtSize(safe, prim.size);
					let x = prim.x;
					if (prim.anchor === 'middle') x -= textWidth / 2;
					else if (prim.anchor === 'end') x -= textWidth;
					const y = pageHeight - prim.y;
					const color = toPdfColor(prim.color);
					const opacity = prim.color.a / 255;

					page.drawText(safe, {
						x,
						y,
						size: prim.size,
						font,
						color,
						opacity,
					});
					if (prim.underline) {
						page.drawLine({
							start: { x, y: y - prim.size * 0.12 },
							end: { x: x + textWidth, y: y - prim.size * 0.12 },
							thickness: Math.max(1, prim.size * 0.06),
							color,
							opacity,
						});
					}
					if (prim.strike) {
						page.drawLine({
							start: { x, y: y + prim.size * 0.3 },
							end: { x: x + textWidth, y: y + prim.size * 0.3 },
							thickness: Math.max(1, prim.size * 0.06),
							color,
							opacity,
						});
					}
					break;
				}
			}
		}
	}

	return Buffer.from(await pdfDoc.save());
}

export interface SbaExportOptions {
	assets?: AssetMap;
	externalPdfs?: Map<string, Buffer>;
	pageIndices?: number[];
	skipEmptyTrailingPage?: boolean;
}

function cloneBsonValue(value: any): any {
	if (value === null || value === undefined) return value;
	if (Buffer.isBuffer(value)) return Buffer.from(value);
	if (value instanceof Uint8Array) return Buffer.from(value);
	if (value instanceof Date) return new Date(value.getTime());
	if (Array.isArray(value)) return value.map((v) => cloneBsonValue(v));
	if (typeof value === 'object') {
		const out: Record<string, any> = {};
		for (const [k, v] of Object.entries(value)) {
			out[k] = cloneBsonValue(v);
		}
		return out;
	}
	return value;
}

/**
 * Export a note (or a subset of its pages) as a Saber `.sba` ZIP archive
 * (`main.sbn2` + `main.sbn2.0`, `main.sbn2.1`, ...).
 */
export function exportNoteToSba(
	note: SaberNote,
	options: SbaExportOptions = {},
): Buffer {
	const pages = allPages(note);
	const indices = resolveExportPageIndices(note, {
		pageIndices: options.pageIndices,
		skipEmptyTrailingPage: options.skipEmptyTrailingPage,
	});
	const isFullDocument =
		indices.length === pages.length &&
		indices.every((idx, pos) => idx === pos);

	const hasExternalPdfs = Boolean(options.externalPdfs && options.externalPdfs.size > 0);

	// Fast path: full `.sbn2` note with no external PDFs -> preserve original BSON verbatim
	if (isFullDocument && note.sourceFormat !== 'sbn' && note.sourceBytes && !hasExternalPdfs) {
		const entries: ZipEntry[] = [{ name: 'main.sbn2', data: note.sourceBytes }];
		if (options.assets) {
			const sortedKeys = [...options.assets.keys()].sort((a, b) => a - b);
			for (const idx of sortedKeys) {
				const asset = options.assets.get(idx);
				if (asset) entries.push({ name: `main.sbn2.${idx}`, data: asset.data });
			}
		}
		return zip(entries);
	}

	// Build/subset raw BSON document and re-index referenced + external PDF assets
	const clonedRaw = cloneBsonValue(note.raw);
	const mainPagesCount = Array.isArray(clonedRaw.z) ? clonedRaw.z.length : 0;

	const rawPages: any[] = [];
	if (Array.isArray(clonedRaw.z)) rawPages.push(...clonedRaw.z);
	if (clonedRaw.area && typeof clonedRaw.area === 'object') {
		if (Array.isArray(clonedRaw.area.u)) rawPages.push(...clonedRaw.area.u);
		if (Array.isArray(clonedRaw.area.g)) {
			for (const g of clonedRaw.area.g) {
				if (Array.isArray(g?.z)) rawPages.push(...g.z);
			}
		}
	}

	if (!isFullDocument) {
		const selectedPages = indices.map((idx) => rawPages[idx]).filter(Boolean);
		clonedRaw.z = selectedPages;
		delete clonedRaw.area;
		clonedRaw.c = 0;
	} else if (mainPagesCount === 0 && rawPages.length > 0) {
		clonedRaw.z = rawPages;
	}

	const remappedAssets: Buffer[] = [];
	const assetIndexRemap = new Map<number, number>();
	const extPdfRemap = new Map<string, number>();

	const rewriteImageEntry = (imgObj: any) => {
		if (!imgObj || typeof imgObj !== 'object') return;
		if (imgObj.epdf && typeof imgObj.epath === 'string' && options.externalPdfs?.has(imgObj.epath)) {
			let newIdx = extPdfRemap.get(imgObj.epath);
			if (newIdx === undefined) {
				newIdx = remappedAssets.length;
				remappedAssets.push(options.externalPdfs.get(imgObj.epath)!);
				extPdfRemap.set(imgObj.epath, newIdx);
			}
			delete imgObj.epdf;
			delete imgObj.epath;
			imgObj.a = newIdx;
			return;
		}
		if (typeof imgObj.a === 'number' && options.assets?.has(imgObj.a)) {
			let newIdx = assetIndexRemap.get(imgObj.a);
			if (newIdx === undefined) {
				newIdx = remappedAssets.length;
				remappedAssets.push(options.assets.get(imgObj.a)!.data);
				assetIndexRemap.set(imgObj.a, newIdx);
			}
			imgObj.a = newIdx;
		}
	};

	const walkPages = (list: any[]) => {
		for (const p of list) {
			if (!p || typeof p !== 'object') continue;
			if (p.b && typeof p.b === 'object') rewriteImageEntry(p.b);
			if (Array.isArray(p.i)) {
				for (const imgObj of p.i) rewriteImageEntry(imgObj);
			}
		}
	};

	if (Array.isArray(clonedRaw.z)) walkPages(clonedRaw.z);
	if (clonedRaw.area && typeof clonedRaw.area === 'object') {
		if (Array.isArray(clonedRaw.area.u)) walkPages(clonedRaw.area.u);
		if (Array.isArray(clonedRaw.area.g)) {
			for (const g of clonedRaw.area.g) {
				if (Array.isArray(g?.z)) walkPages(g.z);
			}
		}
	}

	const bsonBytes = Buffer.from(BSON.serialize(clonedRaw));
	const entries: ZipEntry[] = [{ name: 'main.sbn2', data: bsonBytes }];
	for (let i = 0; i < remappedAssets.length; i++) {
		entries.push({ name: `main.sbn2.${i}`, data: remappedAssets[i] });
	}
	return zip(entries);
}
