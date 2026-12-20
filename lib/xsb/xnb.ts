/**
 * The decrypted `.xsb` body is the xSaber note/canvas codec's own bundle: a ZIP with a
 * `manifest.json` (format `xnote` or `xcanvas`) plus stored image assets. This module turns that
 * manifest into the node's backend-independent page display lists, so a `.xsb` file can be
 * exported as PNG/PDF in the selected output format instead of being handed out as raw bytes.
 *
 * A body that is not a readable `xnote`/`xcanvas` bundle returns null, and the caller falls back
 * to handing out the bundle.
 */
import { unzip } from '../zip';
import { getPolygon, StrokeQuality, type PV } from '../saber/freehand';
import { noteFromJson, type SaberNote } from '../saber/note';
import {
	PathBuilder,
	ellipsePath,
	imageSize,
	polygonPath,
	rgba,
	roundedRectPath,
	smoothPathFromPolygon,
	type AssetMap,
	type PageRender,
	type Primitive,
	type Rgba,
} from '../saber/render';

export interface XnbPage {
	width: number;
	height: number;
	items: Record<string, any>[];
	style: Record<string, any>;
	/** Translation applied to the content (canvas bounds -> page origin). */
	offset?: { x: number; y: number };
}

export interface XnbDocument {
	format: 'xnote' | 'xcanvas';
	dpi: number;
	style: Record<string, any>;
	pages: XnbPage[];
	entries: Map<string, Buffer>;
}

function num(value: any, fallback: number): number {
	return typeof value === 'number' && Number.isFinite(value) ? value : fallback;
}

function clamp(value: number, lo: number, hi: number): number {
	return Math.min(hi, Math.max(lo, value));
}

function clampByte(value: number): number {
	return clamp(Math.round(value), 0, 255);
}

function toRgba(value: any, fallback: Rgba): Rgba {
	if (Array.isArray(value) && value.length >= 3) {
		const r = Number(value[0]);
		const g = Number(value[1]);
		const b = Number(value[2]);
		const a = value.length >= 4 ? Number(value[3]) : 255;
		if ([r, g, b, a].every(Number.isFinite)) {
			return { r: clampByte(r), g: clampByte(g), b: clampByte(b), a: clampByte(a) };
		}
	}
	return fallback;
}

function argbFromRgba(c: Rgba): number {
	return ((c.a << 24) | (c.r << 16) | (c.g << 8) | c.b) >>> 0;
}

function mimeForAsset(name: string): string {
	const lower = name.toLowerCase();
	if (lower.endsWith('.png')) return 'image/png';
	if (lower.endsWith('.jpg') || lower.endsWith('.jpeg')) return 'image/jpeg';
	if (lower.endsWith('.svg')) return 'image/svg+xml';
	if (lower.endsWith('.webp')) return 'image/webp';
	if (lower.endsWith('.gif')) return 'image/gif';
	if (lower.endsWith('.pdf')) return 'application/pdf';
	return 'application/octet-stream';
}

function rectOf(value: any): [number, number, number, number] | null {
	if (Array.isArray(value) && value.length >= 4) {
		const vals = value.slice(0, 4).map(Number);
		if (vals.every(Number.isFinite)) return vals as [number, number, number, number];
	}
	return null;
}

function boundsOfItems(items: Record<string, any>[]): {
	minX: number;
	minY: number;
	maxX: number;
	maxY: number;
} | null {
	let minX = Infinity;
	let minY = Infinity;
	let maxX = -Infinity;
	let maxY = -Infinity;
	const add = (x: number, y: number) => {
		if (!Number.isFinite(x) || !Number.isFinite(y)) return;
		minX = Math.min(minX, x);
		minY = Math.min(minY, y);
		maxX = Math.max(maxX, x);
		maxY = Math.max(maxY, y);
	};
	const addRect = (rect: [number, number, number, number] | null) => {
		if (!rect) return;
		add(rect[0], rect[1]);
		add(rect[0] + rect[2], rect[1] + rect[3]);
	};
	for (const item of items) {
		if (!item || typeof item !== 'object') continue;
		if (Array.isArray(item.samples)) {
			for (const s of item.samples) {
				if (Array.isArray(s)) add(Number(s[0]), Number(s[1]));
			}
		}
		if (Array.isArray(item.points)) {
			for (const p of item.points) {
				if (Array.isArray(p)) add(Number(p[0]), Number(p[1]));
			}
		}
		if (Array.isArray(item.start)) add(Number(item.start[0]), Number(item.start[1]));
		if (Array.isArray(item.end)) add(Number(item.end[0]), Number(item.end[1]));
		if (Array.isArray(item.pos)) add(Number(item.pos[0]), Number(item.pos[1]));
		if (Array.isArray(item.rect)) addRect(rectOf(item.rect));
		if (item.kind === 'image' && !Array.isArray(item.rect)) {
			const x = num(item.x, 0);
			const y = num(item.y, 0);
			addRect([x, y, num(item.width, 0), num(item.height, 0)]);
		}
	}
	if (!Number.isFinite(minX) || !Number.isFinite(minY) || !Number.isFinite(maxX) || !Number.isFinite(maxY)) {
		return null;
	}
	return { minX, minY, maxX, maxY };
}

/** Parse the decrypted `.xsb` body, or null when it is not an `xnote`/`xcanvas` bundle. */
export function parseXnbBody(body: Buffer): XnbDocument | null {
	let entries: Map<string, Buffer>;
	try {
		entries = unzip(body);
	} catch {
		return null;
	}
	const manifestBuf = entries.get('manifest.json');
	if (!manifestBuf) return null;
	let manifest: Record<string, any>;
	try {
		manifest = JSON.parse(manifestBuf.toString('utf8'));
	} catch {
		return null;
	}
	if (!manifest || typeof manifest !== 'object') return null;
	const format = manifest.format;
	if (format !== 'xnote' && format !== 'xcanvas') return null;
	const dpi = num(manifest.dpi, 150);

	if (format === 'xnote') {
		const rawPages = Array.isArray(manifest.pages) ? manifest.pages : [];
		const pages: XnbPage[] = [];
		for (const p of rawPages) {
			if (!p || typeof p !== 'object') continue;
			const width = num(p.width, 1240);
			const height = num(p.height, 1754);
			pages.push({
				width: width > 0 ? width : 1240,
				height: height > 0 ? height : 1754,
				items: Array.isArray(p.items) ? p.items : [],
				style: p.style && typeof p.style === 'object' ? p.style : {},
			});
		}
		return { format, dpi, style: manifest.style && typeof manifest.style === 'object' ? manifest.style : {}, pages, entries };
	}

	const items = Array.isArray(manifest.items) ? manifest.items : [];
	const bounds = boundsOfItems(items);
	const pad = 40;
	const width = bounds ? Math.max(200, bounds.maxX - bounds.minX + pad * 2) : 1240;
	const height = bounds ? Math.max(200, bounds.maxY - bounds.minY + pad * 2) : 1754;
	const offset = bounds ? { x: pad - bounds.minX, y: pad - bounds.minY } : { x: 0, y: 0 };
	const bg = manifest.background && typeof manifest.background === 'object' ? manifest.background : {};
	const style = {
		page_color: bg.paper_color,
		template: bg.pattern,
		pattern_color: bg.pattern_color,
		spacing: bg.spacing,
	};
	return {
		format,
		dpi,
		style: {},
		pages: [{ width, height, items, style, offset }],
		entries,
	};
}

interface ResolvedStyle {
	paper: Rgba;
	pattern: string;
	patternColor: Rgba;
	spacing: number;
}

function resolveStyle(doc: XnbDocument, page: XnbPage, fallbackPaper?: number[] | null): ResolvedStyle {
	const ps = page.style ?? {};
	const ds = doc.style ?? {};
	const paper = toRgba(ps.page_color ?? ds.page_color ?? fallbackPaper, rgba(252, 252, 252, 255));
	const pattern = String(ps.pattern ?? ps.template ?? ds.pattern ?? ds.template ?? 'none');
	const patternColor = toRgba(
		ps.pattern_color ?? ds.pattern_color,
		{ r: 150, g: 150, b: 150, a: 128 },
	);
	const spacing = num(ps.spacing ?? ds.spacing, 64);
	return { paper, pattern, patternColor, spacing: spacing > 0 ? spacing : 64 };
}

function patternPrimitives(style: ResolvedStyle, width: number, height: number): Primitive[] {
	const out: Primitive[] = [];
	const spacing = style.spacing;
	const color = style.patternColor;
	if (style.pattern === 'lines') {
		for (let y = spacing; y < height; y += spacing) {
			out.push({ kind: 'line', x1: 0, y1: y, x2: width, y2: y, stroke: color, strokeWidth: 1.5 });
		}
	} else if (style.pattern === 'grid') {
		for (let y = spacing; y < height; y += spacing) {
			out.push({ kind: 'line', x1: 0, y1: y, x2: width, y2: y, stroke: color, strokeWidth: 1.5 });
		}
		for (let x = spacing; x < width; x += spacing) {
			out.push({ kind: 'line', x1: x, y1: 0, x2: x, y2: height, stroke: color, strokeWidth: 1.5 });
		}
	} else if (style.pattern === 'dots') {
		for (let y = spacing; y < height; y += spacing) {
			for (let x = spacing; x < width; x += spacing) {
				out.push({ kind: 'path', d: ellipsePath(x, y, 2, 2), fill: color });
			}
		}
	}
	return out;
}

interface RenderCtx {
	entries: Map<string, Buffer>;
	ox: number;
	oy: number;
}

function strokePrimitives(item: Record<string, any>, ctx: RenderCtx): Primitive[] {
	const cfg = item.config && typeof item.config === 'object' ? item.config : {};
	const tool = String(item.tool ?? 'pen');
	const color = toRgba(cfg.rgba, rgba(0, 0, 0, 255));
	const defaultWidth = tool === 'highlighter' ? 12 : tool === 'pencil' ? 3 : 4;
	const baseWidth = Math.max(0.1, num(cfg.base_width, defaultWidth));
	const pressureEnabled = cfg.pressure_enabled !== false;
	const pressureMin = clamp(num(cfg.pressure_min_factor, 0.4), 0, 1);

	const samples = Array.isArray(item.samples) ? item.samples : [];
	const pv: PV[] = [];
	const pressures: number[] = [];
	for (const s of samples) {
		if (!Array.isArray(s) || s.length < 2) continue;
		const x = Number(s[0]);
		const y = Number(s[1]);
		if (!Number.isFinite(x) || !Number.isFinite(y)) continue;
		const rawP = s.length >= 3 ? Number(s[2]) : NaN;
		const p = Number.isFinite(rawP) ? clamp(rawP, 0, 1) : null;
		if (p !== null) pressures.push(p);
		pv.push({ x: x + ctx.ox, y: y + ctx.oy, pressure: p });
	}
	if (pv.length === 0) return [];

	const opacity = cfg.opacity !== undefined && cfg.opacity !== null ? clamp(num(cfg.opacity, 1), 0, 1) : null;
	const alpha = opacity !== null ? Math.round(color.a * opacity) : color.a;
	const fillColor = (): Rgba => ({ ...color, a: alpha });

	if (tool === 'highlighter') {
		const highlighterAlpha =
			cfg.highlighter_alpha !== undefined && cfg.highlighter_alpha !== null
				? clamp(num(cfg.highlighter_alpha, 0.35), 0, 1)
				: 0.35;
		const highlighterFill = (d: string): Primitive => ({
			kind: 'path',
			d,
			fill: { ...color, a: 255 },
			fillOpacity: highlighterAlpha,
			blendMode: 'darken',
		});
		if (pv.length === 1 || isPointLike(pv, baseWidth)) {
			const p = pv[0].pressure ?? (pressures.length ? pressures[0] : 1);
			const radius = Math.max(0.5, (baseWidth / 2) * (pressureEnabled ? pressureMin + (1 - pressureMin) * p : 1));
			return [highlighterFill(ellipsePath(pv[0].x, pv[0].y, radius * 1.5, radius))];
		}
		const options = strokeOptions(item, baseWidth, pressureEnabled, pressureMin, pressures.length > 0);
		const polygon = getPolygon(pv, options, StrokeQuality.high);
		const d = smoothPathFromPolygon(polygon);
		return d ? [highlighterFill(d)] : [];
	}

	if (pv.length === 1 || isPointLike(pv, baseWidth)) {
		let pressureSum = 0;
		for (const p of pressures) pressureSum += p;
		const pressure = pressures.length > 0 ? pressureSum / pressures.length : 1;
		const radius = Math.max(
			0.5,
			(baseWidth / 2) * (pressureEnabled ? pressureMin + (1 - pressureMin) * pressure : 1),
		);
		return [{ kind: 'path', d: ellipsePath(pv[0].x, pv[0].y, radius, radius), fill: fillColor() }];
	}

	const options = strokeOptions(item, baseWidth, pressureEnabled, pressureMin, pressures.length > 0);
	const polygon = getPolygon(pv, options, StrokeQuality.high);
	const d = smoothPathFromPolygon(polygon);
	if (!d) return [];
	return [{ kind: 'path', d, fill: fillColor() }];
}

function isPointLike(pv: PV[], baseWidth: number): boolean {
	if (pv.length === 0) return true;
	let minX = pv[0].x;
	let maxX = pv[0].x;
	let minY = pv[0].y;
	let maxY = pv[0].y;
	for (const p of pv) {
		minX = Math.min(minX, p.x);
		maxX = Math.max(maxX, p.x);
		minY = Math.min(minY, p.y);
		maxY = Math.max(maxY, p.y);
	}
	const maxDistance = Math.max(2, baseWidth * 0.5);
	return maxX - minX <= maxDistance && maxY - minY <= maxDistance;
}

function strokeOptions(
	item: Record<string, any>,
	baseWidth: number,
	pressureEnabled: boolean,
	pressureMin: number,
	hasPressure: boolean,
) {
	const straight = Boolean(item.straight);
	return {
		size: baseWidth,
		thinning: pressureEnabled ? clamp(1 - 2 * pressureMin, 0, 0.9) : 0,
		smoothing: straight ? 0 : 0.5,
		streamline: straight ? 0 : 0.5,
		simulatePressure: pressureEnabled && !hasPressure,
		startCap: true,
		endCap: true,
		isComplete: true,
	};
}

function imagePrimitives(item: Record<string, any>, ctx: RenderCtx): Primitive[] {
	const asset = String(item.asset ?? '');
	const data = ctx.entries.get(asset);
	if (!data) return [];
	const rect =
		rectOf(item.rect) ??
		([num(item.x, 0), num(item.y, 0), num(item.width, 0), num(item.height, 0)] as [
			number,
			number,
			number,
			number,
		]);
	const x = rect[0] + ctx.ox;
	const y = rect[1] + ctx.oy;
	const w = rect[2];
	const h = rect[3];
	if (!(w > 0 && h > 0)) return [];

	const mime = mimeForAsset(asset);
	const natural = imageSize(data, mime);
	const nw = Math.max(1, num(item.src_w, natural?.w || w));
	const nh = Math.max(1, num(item.src_h, natural?.h || h));

	const part = rectOf(item.part);
	const clip =
		part && part[2] > 0 && part[3] > 0 ? { x: part[0], y: part[1], w: part[2], h: part[3] } : undefined;

	const flip = String(item.flip ?? '');
	return [
		{
			kind: 'image',
			data,
			mime,
			x,
			y,
			w,
			h,
			clip,
			naturalW: nw,
			naturalH: nh,
			rotation: num(item.angle, 0),
			flipX: flip.includes('x'),
			flipY: flip.includes('y'),
			pdfPage: 0,
		},
	];
}

function wrapText(text: string, maxWidth: number, size: number): string[] {
	const out: string[] = [];
	const widthOf = (s: string) => s.length * size * 0.55;
	for (const paragraph of text.split(/\r?\n/)) {
		if (paragraph === '') {
			out.push('');
			continue;
		}
		if (!(maxWidth > 0)) {
			out.push(paragraph);
			continue;
		}
		let line = '';
		for (const part of paragraph.split(/(\s+)/)) {
			if (!part) continue;
			if (widthOf(line + part) <= maxWidth || line === '') {
				if (line === '' && widthOf(part) > maxWidth) {
					let chunk = '';
					for (const ch of part) {
						if (widthOf(chunk + ch) > maxWidth && chunk !== '') {
							out.push(chunk);
							chunk = '';
						}
						chunk += ch;
					}
					line = chunk;
				} else {
					line += part;
				}
			} else {
				out.push(line.replace(/\s+$/, ''));
				line = part.replace(/^\s+/, '');
			}
		}
		out.push(line.replace(/\s+$/, ''));
	}
	return out;
}

const PT_TO_PX = 150 / 72;

function textPrimitives(item: Record<string, any>, ctx: RenderCtx): Primitive[] {
	const text = String(item.text ?? '');
	if (!text.trim()) return [];
	const pos = Array.isArray(item.pos) ? item.pos : [item.x, item.y];
	const x = num(pos?.[0], 0) + ctx.ox;
	const y = num(pos?.[1], 0) + ctx.oy;
	const size = Math.max(4, num(item.point_size, 13) * PT_TO_PX);
	const color = toRgba(item.rgba, rgba(0, 0, 0, 255));
	const autoWidth = Boolean(item.auto_width);
	const boxWidth = num(item.width, 300);
	const lines = wrapText(text, autoWidth ? 0 : boxWidth, size);
	const lineHeight = size * 1.35;
	const out: Primitive[] = [];

	if (item.box_fill || item.box_border) {
		const boxHeight = Math.max(lineHeight, lines.length * lineHeight) + size * 0.4;
		const boxW = autoWidth ? Math.max(1, ...lines.map((l) => l.length * size * 0.55)) : boxWidth;
		const corner = num(item.box_corner, 0);
		const d = roundedRectPath(x, y, boxW, boxHeight, corner);
		if (item.box_fill) out.push({ kind: 'path', d, fill: toRgba(item.box_fill, rgba(255, 255, 255, 255)) });
		if (item.box_border) {
			out.push({
				kind: 'path',
				d,
				stroke: toRgba(item.box_border, color),
				strokeWidth: Math.max(1, num(item.box_border_width, 1)),
			});
		}
	}

	for (let i = 0; i < lines.length; i++) {
		if (!lines[i]) continue;
		out.push({
			kind: 'text',
			x,
			y: y + size + i * lineHeight,
			text: lines[i],
			size,
			color,
		});
	}
	return out;
}

function shapePrimitives(item: Record<string, any>, ctx: RenderCtx): Primitive[] {
	const strokeColor = toRgba(item.stroke_rgba, rgba(0, 0, 0, 255));
	const strokeWidth = Math.max(0.1, num(item.stroke_width, 3));
	const fillColor = item.fill_rgba != null ? toRgba(item.fill_rgba, rgba(0, 0, 0, 0)) : null;
	const baseKind = String(item.shape ?? 'rectangle');
	const geom =
		typeof item.geom === 'string' && item.geom
			? item.geom
			: typeof item.flip_geom === 'string' && item.flip_geom
				? item.flip_geom
				: '';
	const shapeId = geom || baseKind;
	const angle = num(item.angle, 0);
	const isFillOnly = item.kind === 'fill' || shapeId === 'fill';
	const isGlyphs = item.kind === 'glyphs' || shapeId === 'glyphs';

	const pts: Array<[number, number]> = Array.isArray(item.points)
		? item.points
				.filter((p: any) => Array.isArray(p) && p.length >= 2)
				.map((p: any) => [Number(p[0]) + ctx.ox, Number(p[1]) + ctx.oy] as [number, number])
		: [];

	const out: Primitive[] = [];
	let minX = Infinity;
	let minY = Infinity;
	let maxX = -Infinity;
	let maxY = -Infinity;
	const addPt = (x: number, y: number) => {
		minX = Math.min(minX, x);
		minY = Math.min(minY, y);
		maxX = Math.max(maxX, x);
		maxY = Math.max(maxY, y);
	};
	for (const [px, py] of pts) addPt(px, py);

	if (pts.length >= 2) {
		const isOpen =
			isGlyphs || isFillOnly
				? false
				: shapeId === 'polyline' || shapeId === 'curve' || shapeId === 'line' || shapeId === 'arrow';
		let d: string;
		if (isOpen) {
			const pb = new PathBuilder();
			pb.moveTo(pts[0][0], pts[0][1]);
			for (let i = 1; i < pts.length; i++) pb.lineTo(pts[i][0], pts[i][1]);
			d = pb.toSvg();
		} else {
			d = polygonPath(pts);
		}
		if (isFillOnly || isGlyphs) {
			out.push({ kind: 'path', d, fill: fillColor ?? strokeColor });
		} else {
			if (fillColor) out.push({ kind: 'path', d, fill: fillColor });
			out.push({ kind: 'path', d, stroke: strokeColor, strokeWidth });
		}
	} else {
		const rect = rectOf(item.rect);
		let left: number;
		let top: number;
		let right: number;
		let bottom: number;
		if (rect) {
			left = rect[0] + ctx.ox;
			top = rect[1] + ctx.oy;
			right = left + rect[2];
			bottom = top + rect[3];
		} else {
			const start = Array.isArray(item.start) ? item.start : [0, 0];
			const end = Array.isArray(item.end) ? item.end : [0, 0];
			left = Math.min(num(start[0], 0), num(end[0], 0)) + ctx.ox;
			top = Math.min(num(start[1], 0), num(end[1], 0)) + ctx.oy;
			right = Math.max(num(start[0], 0), num(end[0], 0)) + ctx.ox;
			bottom = Math.max(num(start[1], 0), num(end[1], 0)) + ctx.oy;
		}
		let x = left;
		let y = top;
		let w = right - left;
		let h = bottom - top;
		addPt(left, top);
		addPt(right, bottom);

		let d = '';
		if (shapeId === 'line' || shapeId === 'arrow') {
			const start = Array.isArray(item.start) ? item.start : [left, top];
			const end = Array.isArray(item.end) ? item.end : [right, bottom];
			const pb = new PathBuilder();
			pb.moveTo(num(start[0], left) + ctx.ox, num(start[1], top) + ctx.oy);
			pb.lineTo(num(end[0], right) + ctx.ox, num(end[1], bottom) + ctx.oy);
			d = pb.toSvg();
			if (shapeId === 'arrow') {
				const radius = Math.atan2(
					num(end[1], bottom) - num(start[1], top),
					num(end[0], right) - num(start[0], left),
				);
				const ax = num(end[0], right) + ctx.ox;
				const ay = num(end[1], bottom) + ctx.oy;
				const len = Math.max(8, strokeWidth * 3);
				for (const side of [-1, 1]) {
					pb.moveTo(ax, ay).lineTo(
						ax - len * Math.cos(radius + side * 0.5),
						ay - len * Math.sin(radius + side * 0.5),
					);
				}
				d = pb.toSvg();
			}
		} else if (w <= 0 || h <= 0) {
			return out;
		} else if (shapeId === 'ellipse' || shapeId === 'circle') {
			d = ellipsePath(x + w / 2, y + h / 2, w / 2, h / 2, angle);
		} else if (shapeId === 'triangle' || shapeId === 'right_triangle') {
			d = polygonPath([
				[x + w / 2, y],
				[x + w, y + h],
				[x, y + h],
			]);
		} else if (shapeId === 'diamond') {
			d = polygonPath([
				[x + w / 2, y],
				[x + w, y + h / 2],
				[x + w / 2, y + h],
				[x, y + h / 2],
			]);
		} else {
			const corner =
				shapeId === 'rounded_rect' || shapeId === 'capsule' ? Math.min(w, h) * 0.25 : 0;
			d = roundedRectPath(x, y, w, h, corner, angle);
		}
		if (fillColor && shapeId !== 'line' && shapeId !== 'arrow') {
			out.push({ kind: 'path', d, fill: fillColor });
		}
		out.push({ kind: 'path', d, stroke: strokeColor, strokeWidth });
	}

	// label
	const label = item.label;
	if (label && typeof label === 'object' && typeof label.text === 'string' && label.text.trim()) {
		const fontSize = Math.max(4, num(label.point_size, 13) * PT_TO_PX);
		const labelColor = toRgba(label.rgba, strokeColor);
		const at = clamp(
			typeof item.label_at === 'number' ? item.label_at : num(label.at, 0.5),
			0,
			1,
		);
		let lx: number;
		let ly: number;
		if (shapeId === 'line' || shapeId === 'arrow') {
			const start = Array.isArray(item.start) ? item.start : [minX, minY];
			const end = Array.isArray(item.end) ? item.end : [maxX, maxY];
			lx = num(start[0], minX) + ctx.ox + (num(end[0], maxX) - num(start[0], minX)) * at;
			ly = num(start[1], minY) + ctx.oy + (num(end[1], maxY) - num(start[1], minY)) * at;
		} else {
			lx = (minX + maxX) / 2;
			ly = (minY + maxY) / 2;
		}
		const textWidth = label.text.length * fontSize * 0.55;
		out.push({
			kind: 'text',
			x: clamp(lx - textWidth / 2, minX, Math.max(minX, maxX - textWidth)),
			y: ly + fontSize * 0.35,
			text: label.text,
			size: fontSize,
			color: labelColor,
		});
	}
	return out;
}

function tapePrimitives(item: Record<string, any>, ctx: RenderCtx): Primitive[] {
	const pts: Array<[number, number]> = Array.isArray(item.points)
		? item.points
				.filter((p: any) => Array.isArray(p) && p.length >= 2)
				.map((p: any) => [Number(p[0]) + ctx.ox, Number(p[1]) + ctx.oy] as [number, number])
		: [];
	if (pts.length < 2) return [];
	const pb = new PathBuilder();
	pb.moveTo(pts[0][0], pts[0][1]);
	for (let i = 1; i < pts.length; i++) pb.lineTo(pts[i][0], pts[i][1]);
	const width = Math.max(1, num(item.width, 36));
	return [
		{
			kind: 'path',
			d: pb.toSvg(),
			stroke: toRgba(item.rgba, rgba(255, 235, 59, 180)),
			strokeWidth: width,
		},
	];
}

function linkedNotePrimitives(item: Record<string, any>, ctx: RenderCtx): Primitive[] {
	const rect = rectOf(item.rect) ?? [
		num(item.x, 0),
		num(item.y, 0),
		num(item.width, 360),
		num(item.height, 96),
	];
	const x = rect[0] + ctx.ox;
	const y = rect[1] + ctx.oy;
	const w = Math.max(10, rect[2]);
	const h = Math.max(10, rect[3]);
	const label = String(item.target_name ?? item.target ?? 'Linked note');
	const fontSize = Math.max(12, Math.min(18, h * 0.24));
	return [
		{
			kind: 'path',
			d: roundedRectPath(x, y, w, h, 12),
			fill: rgba(242, 244, 248, 255),
			stroke: rgba(160, 168, 180, 200),
			strokeWidth: 1.5,
		},
		{
			kind: 'text',
			x: x + 18,
			y: y + h / 2 + fontSize * 0.35,
			text: `[Link] ${label}`,
			size: fontSize,
			color: rgba(35, 42, 54, 255),
		},
	];
}

interface AssetInfo {
	assets: AssetMap;
	indexByAsset: Map<string, number>;
}

function collectAssets(doc: XnbDocument): AssetInfo {
	const assets: AssetMap = new Map();
	const indexByAsset = new Map<string, number>();
	for (const page of doc.pages) {
		for (const item of page.items) {
			if (!item || item.kind !== 'image') continue;
			const name = String(item.asset ?? '');
			if (!name || indexByAsset.has(name)) continue;
			const data = doc.entries.get(name);
			if (!data) continue;
			const idx = assets.size;
			assets.set(idx, { data, mime: mimeForAsset(name) });
			indexByAsset.set(name, idx);
		}
	}
	return { assets, indexByAsset };
}

/** Build the page display lists for a decrypted `.xsb` body. */
export function buildXnbPageRenders(
	doc: XnbDocument,
	options: { paperColor?: number[] | null } = {},
): PageRender[] {
	return doc.pages.map((page) => {
		const style = resolveStyle(doc, page, options.paperColor);
		const ox = page.offset?.x ?? 0;
		const oy = page.offset?.y ?? 0;
		const ctx: RenderCtx = { entries: doc.entries, ox, oy };
		const primitives: Primitive[] = [
			{ kind: 'rect', x: 0, y: 0, w: page.width, h: page.height, fill: style.paper },
			...patternPrimitives(style, page.width, page.height),
		];
		for (const item of page.items) {
			if (!item || typeof item !== 'object') continue;
			switch (item.kind) {
				case 'stroke':
					primitives.push(...strokePrimitives(item, ctx));
					break;
				case 'image':
					primitives.push(...imagePrimitives(item, ctx));
					break;
				case 'text':
					primitives.push(...textPrimitives(item, ctx));
					break;
				case 'shape':
				case 'glyphs':
				case 'fill':
					primitives.push(...shapePrimitives(item, ctx));
					break;
				case 'tape':
					primitives.push(...tapePrimitives(item, ctx));
					break;
				case 'linked_note':
					primitives.push(...linkedNotePrimitives(item, ctx));
					break;
				default:
					break;
			}
		}
		return { width: page.width, height: page.height, primitives };
	});
}

/**
 * Convert a `.xsb` body to a legacy Saber note + asset map, best-effort, for the SBA export
 * option. Positions of text items are not preserved in the Saber flow model.
 */
export function xnbToSaberNote(doc: XnbDocument): { note: SaberNote; assets: AssetMap } {
	const info = collectAssets(doc);
	const z: any[] = [];
	doc.pages.forEach((page, pageIdx) => {
		const strokes: any[] = [];
		const images: any[] = [];
		const quill: any[] = [];
		for (const item of page.items) {
			if (!item || typeof item !== 'object') continue;
			if (item.kind === 'stroke') {
				const cfg = item.config && typeof item.config === 'object' ? item.config : {};
				const tool = String(item.tool ?? 'pen');
				const ty = tool === 'pencil' ? 'Pencil' : tool === 'highlighter' ? 'Highlighter' : 'fountainPen';
				const color = toRgba(cfg.rgba, rgba(0, 0, 0, 255));
				const samples = Array.isArray(item.samples) ? item.samples : [];
				const points = samples
					.filter((s: any) => Array.isArray(s) && s.length >= 2)
					.map((s: any) => {
						const rawP = s.length >= 3 ? Number(s[2]) : NaN;
						return {
							x: num(Number(s[0]), 0),
							y: num(Number(s[1]), 0),
							...(Number.isFinite(rawP) ? { p: clamp(rawP, 0, 1) } : {}),
						};
					});
				if (points.length === 0) continue;
				strokes.push({
					shape: null,
					p: points,
					i: pageIdx,
					ty,
					pe: cfg.pressure_enabled !== false,
					c: argbFromRgba(color),
					s: Math.max(0.1, num(cfg.base_width, 4)),
					t: 0.5,
					sm: 0.5,
					sl: 0.5,
					sp: true,
					cs: true,
					ce: true,
					z: 1,
					ox: 0,
					oy: 0,
				});
			} else if (item.kind === 'image') {
				const name = String(item.asset ?? '');
				const idx = info.indexByAsset.get(name);
				if (idx === undefined) continue;
				const rect = rectOf(item.rect) ?? [
					num(item.x, 0),
					num(item.y, 0),
					num(item.width, 0),
					num(item.height, 0),
				];
				const lower = name.toLowerCase();
				const ext = lower.endsWith('.svg') ? '.svg' : lower.endsWith('.pdf') ? '.pdf' : '.png';
				images.push({
					id: images.length,
					e: ext,
					i: pageIdx,
					x: num(rect[0], 0),
					y: num(rect[1], 0),
					w: num(rect[2], 0),
					h: num(rect[3], 0),
					nw: num(item.src_w, num(rect[2], 1)),
					nh: num(item.src_h, num(rect[3], 1)),
					a: idx,
				});
			} else if (item.kind === 'text') {
				const text = String(item.text ?? '');
				if (text.trim()) {
					quill.push({ insert: `${text}\n` });
				}
			}
		}
		z.push({ w: page.width, h: page.height, s: strokes, i: images, q: quill });
	});
	const raw = { v: 20, dt: 'note', ni: 1, p: 'none', l: 40, lt: 3, c: 0, z };
	return { note: noteFromJson(raw), assets: info.assets };
}
