/**
 * The metadata of a `.xsb`, the JSON sealed inside `meta.bin` — mirroring
 * `com.xnotes.xsb.XsbMetadata` in the xSaber app (schema version 1).
 *
 * It is what lists and filters by *without opening the body*: the type, the title, the
 * timestamps, the size, the page setup and the pen state, all encrypted with the body. The
 * load is forgiving like the app's: a missing or malformed field is its default, never a
 * crash, and keys this build does not know are passed through in `extensions`.
 */
import { XsbError } from './format';

export type XsbDocType = 'note' | 'canvas' | 'book';

/** A colour as the app's settings JSON writes one: `[r, g, b, a]`. */
export type XsbColor = [number, number, number, number];

/** The ruling a document's pages or canvas shows. */
export interface XsbGridConfig {
	/** `none`, `lines`, `dots`, `grid`, or an embedded template's key. */
	pattern: string;
	patternColor: XsbColor | null;
	/** Pattern period in content pixels; 0 = not recorded. */
	spacing: number;
	accentColor: XsbColor | null;
	/** Template parameters by name: numbers, and lengths in mm. */
	params: Record<string, number>;
	/** Template colour parameters by name. */
	colors: Record<string, XsbColor>;
}

/** One pen's style, as the file records it (a snapshot of the toolbar). */
export interface XsbPenSnapshot {
	/** The tool id: `pen`, `pencil`, `calligraphy`, `speed`, `taper`, `highlighter`, `dashed`, `eraser`, … */
	tool: string;
	baseWidth: number;
	color: XsbColor | null;
	pressureEnabled: boolean;
	pressureMinFactor: number;
	opacityEnabled: boolean;
	/** Ink opacity, [0, 1]. */
	opacity: number;
	pencil: boolean;
	pencilGrain: number;
}

/** The minimal global snapshot a reader is expected to honour while opening a file. */
export interface XsbGlobalSnapshot {
	/** `system`, `light`, `dark` or `oled` — the writer's appearance. */
	theme: string;
	fingerDraws: boolean;
	detectShapes: boolean;
}

/** The fields of `meta.bin`, as parsed. */
export interface XsbMetadata {
	type: XsbDocType;
	title: string;
	/** Titles by language tag (`{"de": "Urlaub"}`). */
	titles: Record<string, string>;
	/** Epoch ms; 0 = not recorded. */
	created: number;
	/** Epoch ms of the last write; 0 = not recorded. */
	modified: number;
	/** The body's size in bytes as written; 0 = not recorded. */
	sizeBytes: number;
	/** Pages, or canvas items; 0 = not recorded. */
	pageCount: number;
	/** The page size by `PageSize` name, e.g. "A4". */
	pageSize: string;
	/** A custom page's sides in millimetres; 0 = not recorded. */
	customWidthMm: number;
	customHeightMm: number;
	/** `portrait` or `landscape`. */
	orientation: 'portrait' | 'landscape';
	/** The ruling/template the pages show, or null = not recorded. */
	pageType: string | null;
	grid: XsbGridConfig;
	/** Paper colour, or null to take the theme's paper. */
	paperColor: XsbColor | null;
	/** One pen snapshot per tool the writer persisted. */
	pens: XsbPenSnapshot[];
	globals: XsbGlobalSnapshot;
	/** The app version that wrote the file. */
	appVersion: string;
	/** This JSON's schema version. */
	formatVersion: number;
	/** Open slots for later steps: unknown keys pass through here. */
	extensions: Record<string, string>;
}

const GRID_PATTERNS = ['none', 'lines', 'dots', 'grid'];

function str(value: unknown, fallback = ''): string {
	return typeof value === 'string' ? value : fallback;
}

function num(value: unknown, fallback: number): number {
	const n = typeof value === 'number' ? value : typeof value === 'string' ? Number(value) : NaN;
	return Number.isFinite(n) ? n : fallback;
}

function bool(value: unknown, fallback: boolean): boolean {
	return typeof value === 'boolean' ? value : fallback;
}

function intAtLeast(value: unknown, fallback: number, min: number): number {
	return Math.max(min, Math.round(num(value, fallback)));
}

/** Forgiving read of an `[r, g, b(, a)]` colour; short, absent or junk reads as null. */
function parseColor(value: unknown): XsbColor | null {
	if (!Array.isArray(value) || value.length < 3) return null;
	const rgb = value.slice(0, 4).map((v) => clampByte(num(v, 0)));
	if (rgb[0] === undefined || rgb[1] === undefined || rgb[2] === undefined) return null;
	const alpha = rgb[3] ?? 255;
	return [rgb[0], rgb[1], rgb[2], alpha];
}

function clampByte(v: number): number {
	return Math.max(0, Math.min(255, Math.round(v)));
}

/** Forgiving read of a `{key: number}` object, junk entries skipped. */
function numberRecord(value: unknown): Record<string, number> {
	const out: Record<string, number> = {};
	if (value && typeof value === 'object' && !Array.isArray(value)) {
		for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
			if (typeof v === 'number' && Number.isFinite(v)) out[k] = v;
		}
	}
	return out;
}

/** Forgiving read of a `{key: colour}` object, junk entries skipped. */
function colorRecord(value: unknown): Record<string, XsbColor> {
	const out: Record<string, XsbColor> = {};
	if (value && typeof value === 'object' && !Array.isArray(value)) {
		for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
			const c = parseColor(v);
			if (c) out[k] = c;
		}
	}
	return out;
}

/** Forgiving read of a `{key: string}` object, empty values skipped. */
function stringRecord(value: unknown): Record<string, string> {
	const out: Record<string, string> = {};
	if (value && typeof value === 'object' && !Array.isArray(value)) {
		for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
			if (typeof v === 'string' && v.length > 0) out[k] = v;
		}
	}
	return out;
}

function parseJsonObject(value: unknown): Record<string, unknown> | null {
	return value && typeof value === 'object' && !Array.isArray(value)
		? (value as Record<string, unknown>)
		: null;
}

function parseGrid(value: unknown): XsbGridConfig {
	const o = parseJsonObject(value) ?? {};
	const pattern = str(o.pattern, 'none');
	return {
		pattern: pattern === '' ? 'none' : pattern,
		patternColor: parseColor(o.pattern_color),
		spacing: Math.max(0, num(o.spacing, 0)),
		accentColor: parseColor(o.accent_color),
		params: numberRecord(o.params),
		colors: colorRecord(o.colors),
	};
}

function parsePen(value: unknown): XsbPenSnapshot | null {
	const o = parseJsonObject(value);
	if (!o) return null;
	const tool = str(o.tool, '');
	if (tool === '') return null; // an entry with no id is dropped on load, as in the app
	return {
		tool,
		baseWidth: num(o.base_width, 3.0),
		color: parseColor(o.color),
		pressureEnabled: bool(o.pressure_enabled, true),
		pressureMinFactor: num(o.pressure_min_factor, 0.35),
		opacityEnabled: bool(o.opacity_enabled, false),
		opacity: Math.max(0, Math.min(1, num(o.opacity, 0.5))),
		pencil: bool(o.pencil, false),
		pencilGrain: num(o.pencil_grain, 0.65),
	};
}

function parsePens(value: unknown): XsbPenSnapshot[] {
	if (!Array.isArray(value)) return [];
	const out: XsbPenSnapshot[] = [];
	for (const item of value) {
		const pen = parsePen(item);
		if (pen) out.push(pen);
	}
	return out;
}

function parseGlobals(value: unknown): XsbGlobalSnapshot {
	const o = parseJsonObject(value) ?? {};
	return {
		theme: str(o.theme, 'system') === '' ? 'system' : str(o.theme, 'system'),
		fingerDraws: bool(o.finger_draws, false),
		detectShapes: bool(o.detect_shapes, true),
	};
}

function parseType(value: unknown): XsbDocType {
	return value === 'canvas' || value === 'book' ? value : 'note';
}

/** Parse the plaintext of `meta.bin` into an [XsbMetadata]; malformed JSON throws. */
export function parseXsbMetadata(plaintext: Buffer): XsbMetadata {
	let raw: unknown;
	try {
		raw = JSON.parse(plaintext.toString('utf8'));
	} catch (err) {
		throw new XsbError(
			'XSB_BAD_METADATA',
			`the .xsb metadata is not the JSON this format writes (${(err as Error).message})`,
		);
	}
	const o = parseJsonObject(raw);
	if (!o) {
		throw new XsbError('XSB_BAD_METADATA', 'the .xsb metadata is not a JSON object');
	}

	// Unknown top-level keys pass through in `extensions` (string values), next to the
	// explicit `extensions` object the writer may have sealed.
	const known = new Set([
		'type',
		'title',
		'titles',
		'created',
		'modified',
		'size_bytes',
		'page_count',
		'page_size',
		'custom_width_mm',
		'custom_height_mm',
		'orientation',
		'page_type',
		'grid',
		'paper_color',
		'pens',
		'global',
		'app_version',
		'format_version',
		'extensions',
	]);
	const extensions = stringRecord(o.extensions);
	for (const [k, v] of Object.entries(o)) {
		if (!known.has(k) && typeof v === 'string' && v.length > 0) extensions[k] = v;
	}

	const pageTypeRaw = str(o.page_type, '');
	const pageSizeRaw = str(o.page_size, '');
	const orientationRaw = str(o.orientation, 'portrait');

	return {
		type: parseType(o.type),
		title: str(o.title, ''),
		titles: stringRecord(o.titles),
		created: intAtLeast(o.created, 0, 0),
		modified: intAtLeast(o.modified, 0, 0),
		sizeBytes: intAtLeast(o.size_bytes, 0, 0),
		pageCount: intAtLeast(o.page_count, 0, 0),
		pageSize: pageSizeRaw === '' ? 'A4' : pageSizeRaw,
		customWidthMm: Math.max(0, num(o.custom_width_mm, 0)),
		customHeightMm: Math.max(0, num(o.custom_height_mm, 0)),
		orientation: orientationRaw === 'landscape' ? 'landscape' : 'portrait',
		pageType: pageTypeRaw === '' ? null : pageTypeRaw,
		grid: parseGrid(o.grid),
		paperColor: parseColor(o.paper_color),
		pens: parsePens(o.pens),
		globals: parseGlobals(o.global),
		appVersion: str(o.app_version, ''),
		formatVersion: intAtLeast(o.format_version, 1, 0),
		extensions,
	};
}

/** Whether a ruling id is one of the four built-ins, as opposed to a template key. */
export function isKnownGridPattern(pageType: string | null): boolean {
	return pageType !== null && GRID_PATTERNS.includes(pageType);
}