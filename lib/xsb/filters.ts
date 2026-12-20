/**
 * The metadata filter of the "Filter .xsb Files" operation: a plain, dependency-free predicate
 * over an [XsbMetadata]. Every field of the format has a constraint here, and a constraint that
 * is absent, empty or its "any" default never rejects anything — the whole spec is optional.
 */
import { isKnownGridPattern, type XsbMetadata } from './metadata';

/** The `PageSize` names the app's enum defines; anything else is "other". */
const KNOWN_PAGE_SIZES = ['A4', 'A5', 'CUSTOM', 'LETTER', 'LEGAL', 'SLIDE_16_9', 'SLIDE_4_3'];

/** The tool ids a pen snapshot can carry. */
const KNOWN_PEN_TOOLS = [
	'pen',
	'pencil',
	'calligraphy',
	'speed',
	'taper',
	'highlighter',
	'dashed',
	'eraser',
];

/** A tri-state option: `any` (the default, no constraint) plus its two outcomes. */
export type XsbTriOption = string;

/** Every constraint of the filter; an absent or empty one is no constraint at all. */
export interface XsbFilterSpec {
	/** Document types to include (`note`, `canvas`, `book`); empty = any. */
	types?: string[];
	/** Case-insensitive substring of the title or any localized title. */
	titleContains?: string;
	/** Created on or after this instant (ISO date, or epoch ms). */
	createdAfter?: string;
	/** Created on or before this instant. */
	createdBefore?: string;
	/** Modified on or after this instant. */
	modifiedAfter?: string;
	/** Modified on or before this instant. */
	modifiedBefore?: string;
	/** The body's size in bytes as written. */
	sizeBytesMin?: number;
	sizeBytesMax?: number;
	/** Pages (canvas items) as recorded. */
	pageCountMin?: number;
	pageCountMax?: number;
	/** `any`, `none`, `lines`, `dots`, `grid`, or `template` (an embedded template key). */
	pageType?: string;
	/** `any`, `portrait` or `landscape`. */
	orientation?: string;
	/** `any`, a `PageSize` name, or `other`. */
	pageSize?: string;
	/** `any`, `custom` (a custom page's sides recorded) or `standard`. */
	customPageSize?: string;
	customWidthMmMin?: number;
	customWidthMmMax?: number;
	customHeightMmMin?: number;
	customHeightMmMax?: number;
	/** The ruling's own pattern: `any`, `none`, `lines`, `dots`, `grid` or `template`. */
	gridPattern?: string;
	/** `any`, `set` or `unset` — whether a paper colour is recorded. */
	paperColor?: XsbTriOption;
	/** `any`, `with` or `without` — whether pen snapshots travel with the file. */
	penPresence?: XsbTriOption;
	/** Tool ids; included when any persisted pen snapshot has one of them. */
	penTools?: string[];
	/** `any`, `has` or `none` — whether a pencil (graphite) pen is persisted. */
	penPencil?: XsbTriOption;
	/** `any`, `on` or `off` — whether any pen has translucent ink enabled. */
	penOpacity?: XsbTriOption;
	/** The writer's appearance: `any`, `system`, `light`, `dark` or `oled`. */
	theme?: string;
	/** `any`, `on` or `off`. */
	fingerDraws?: XsbTriOption;
	/** `any`, `on` or `off`. */
	detectShapes?: XsbTriOption;
	/** Case-insensitive substring of the writer's app version. */
	appVersionContains?: string;
	/** Metadata schema version floor; 0 or absent = any. */
	formatVersionMin?: number;
	/** `any`, `set` or `unset` — whether the file carries extension keys. */
	hasExtensions?: XsbTriOption;
}

function isAny(value: string | undefined): boolean {
	return value === undefined || value === null || value === '' || value === 'any';
}

function num(value: unknown): number | undefined {
	if (typeof value === 'number' && Number.isFinite(value)) return value;
	if (typeof value === 'string' && value.trim() !== '') {
		const parsed = Number(value);
		if (Number.isFinite(parsed)) return parsed;
	}
	return undefined;
}

/**
 * An instant as epoch ms: an ISO date (what n8n's dateTime hands over), a date string, or a
 * raw epoch-milliseconds number. Undefined when the value is absent or unparseable — which
 * reads as "no constraint", never as "reject everything".
 */
function epochMs(value: string | number | undefined): number | undefined {
	if (value === undefined || value === null || value === '') return undefined;
	if (typeof value === 'number') return Number.isFinite(value) ? value : undefined;
	const parsed = Date.parse(value);
	if (!Number.isNaN(parsed)) return parsed;
	const asNumber = Number(value);
	return Number.isFinite(asNumber) ? asNumber : undefined;
}

function containsInsensitive(haystack: string, needle: string): boolean {
	return haystack.toLowerCase().includes(needle.toLowerCase());
}

function inRange(value: number, min: number | undefined, max: number | undefined): boolean {
	if (min !== undefined && value < min) return false;
	if (max !== undefined && value > max) return false;
	return true;
}

/** A maximum filter value; 0 (the field default) and absent mean "no constraint". */
function maxBound(value: unknown): number | undefined {
	const n = num(value);
	return n !== undefined && n > 0 ? n : undefined;
}

function matchesRuling(pageType: string | null, want: string): boolean {
	if (isAny(want)) return true;
	if (want === 'template') return pageType !== null && !isKnownGridPattern(pageType);
	return pageType === want;
}

/** Whether a metadata record passes every set constraint of [spec]. */
export function matchesXsbFilters(meta: XsbMetadata, spec: XsbFilterSpec = {}): boolean {
	if (!spec || typeof spec !== 'object') return true;

	// type
	if (Array.isArray(spec.types) && spec.types.length > 0 && !spec.types.includes(meta.type)) {
		return false;
	}

	// title (and localized titles)
	const titleNeedle = typeof spec.titleContains === 'string' ? spec.titleContains.trim() : '';
	if (titleNeedle !== '') {
		const titles = [meta.title, ...Object.values(meta.titles)];
		if (!titles.some((t) => containsInsensitive(t, titleNeedle))) return false;
	}

	// created / modified
	const createdAfter = epochMs(spec.createdAfter);
	const createdBefore = epochMs(spec.createdBefore);
	if (createdAfter !== undefined && meta.created < createdAfter) return false;
	if (createdBefore !== undefined && meta.created > createdBefore) return false;
	const modifiedAfter = epochMs(spec.modifiedAfter);
	const modifiedBefore = epochMs(spec.modifiedBefore);
	if (modifiedAfter !== undefined && meta.modified < modifiedAfter) return false;
	if (modifiedBefore !== undefined && meta.modified > modifiedBefore) return false;

	// sizes and counts
	if (!inRange(meta.sizeBytes, num(spec.sizeBytesMin), maxBound(spec.sizeBytesMax))) return false;
	if (!inRange(meta.pageCount, num(spec.pageCountMin), maxBound(spec.pageCountMax))) return false;
	if (
		!inRange(
			meta.customWidthMm,
			num(spec.customWidthMmMin),
			maxBound(spec.customWidthMmMax),
		)
	) {
		return false;
	}
	if (
		!inRange(
			meta.customHeightMm,
			num(spec.customHeightMmMin),
			maxBound(spec.customHeightMmMax),
		)
	) {
		return false;
	}

	// page setup
	if (!matchesRuling(meta.pageType, spec.pageType ?? '')) return false;
	if (!matchesRuling(meta.grid.pattern, spec.gridPattern ?? '')) return false;
	if (!isAny(spec.orientation) && spec.orientation !== meta.orientation) return false;
	if (!isAny(spec.pageSize)) {
		if (spec.pageSize === 'other') {
			if (KNOWN_PAGE_SIZES.includes(meta.pageSize)) return false;
		} else if (spec.pageSize !== meta.pageSize) {
			return false;
		}
	}
	if (!isAny(spec.customPageSize)) {
		const isCustom = meta.customWidthMm > 0 || meta.customHeightMm > 0;
		if (spec.customPageSize === 'custom' && !isCustom) return false;
		if (spec.customPageSize === 'standard' && isCustom) return false;
	}
	if (!isAny(spec.paperColor)) {
		const isSet = meta.paperColor !== null;
		if (spec.paperColor === 'set' && !isSet) return false;
		if (spec.paperColor === 'unset' && isSet) return false;
	}

	// pens
	if (!isAny(spec.penPresence)) {
		if (spec.penPresence === 'with' && meta.pens.length === 0) return false;
		if (spec.penPresence === 'without' && meta.pens.length > 0) return false;
	}
	if (Array.isArray(spec.penTools) && spec.penTools.length > 0) {
		if (!meta.pens.some((p) => spec.penTools!.includes(p.tool))) return false;
	}
	if (!isAny(spec.penPencil)) {
		const hasPencil = meta.pens.some((p) => p.pencil);
		if (spec.penPencil === 'has' && !hasPencil) return false;
		if (spec.penPencil === 'none' && hasPencil) return false;
	}
	if (!isAny(spec.penOpacity)) {
		const hasTranslucent = meta.pens.some((p) => p.opacityEnabled);
		if (spec.penOpacity === 'on' && !hasTranslucent) return false;
		if (spec.penOpacity === 'off' && hasTranslucent) return false;
	}

	// globals
	if (!isAny(spec.theme) && spec.theme !== meta.globals.theme) return false;
	if (!isAny(spec.fingerDraws)) {
		if (spec.fingerDraws === 'on' && !meta.globals.fingerDraws) return false;
		if (spec.fingerDraws === 'off' && meta.globals.fingerDraws) return false;
	}
	if (!isAny(spec.detectShapes)) {
		if (spec.detectShapes === 'on' && !meta.globals.detectShapes) return false;
		if (spec.detectShapes === 'off' && meta.globals.detectShapes) return false;
	}

	// writer and schema
	const versionNeedle =
		typeof spec.appVersionContains === 'string' ? spec.appVersionContains.trim() : '';
	if (versionNeedle !== '' && !containsInsensitive(meta.appVersion, versionNeedle)) return false;
	const formatVersionMin = num(spec.formatVersionMin);
	if (formatVersionMin !== undefined && formatVersionMin > 0 && meta.formatVersion < formatVersionMin) {
		return false;
	}
	if (!isAny(spec.hasExtensions)) {
		const has = Object.keys(meta.extensions).length > 0;
		if (spec.hasExtensions === 'set' && !has) return false;
		if (spec.hasExtensions === 'unset' && has) return false;
	}

	return true;
}

/** The tool ids offered by the pen tool filter. */
export const XSB_PEN_TOOLS = KNOWN_PEN_TOOLS;