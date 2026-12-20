/**
 * The JSON item a "List / Filter / Get .xsb Files" operation emits: where the file is, plus its
 * decrypted metadata flattened for convenience and carried whole under `metadata`.
 */
import type { XsbMetadata } from './metadata';

/** Where an `.xsb` lives, as the WebDAV listing reports it. */
export interface XsbFileLocation {
	/** WebDAV path, e.g. `Saber/School/Math.xsb`. */
	path: string;
	/** Local-style path, e.g. `/School/Math.xsb`. */
	localPath: string;
	/** Folder path, e.g. `/School`. */
	folder: string;
	/** File name with extension, e.g. `Math.xsb`. */
	name: string;
	/** File name without extension, e.g. `Math`. */
	stem: string;
	/** Remote size from the listing, when the server reports one. */
	size?: number;
	/** Remote modification time from the listing, when the server reports one. */
	lastModified?: Date;
}

function isoOrNull(epochMs: number): string | null {
	return epochMs > 0 ? new Date(epochMs).toISOString() : null;
}

function orNull(value: number): number | null {
	return value > 0 ? value : null;
}

/** Flatten a metadata record into the item's fields, keeping the whole record under `metadata`. */
export function describeXsbFile(
	location: XsbFileLocation,
	meta: XsbMetadata,
): Record<string, unknown> {
	return {
		// where the file is
		path: location.path,
		localPath: location.localPath,
		folder: location.folder,
		name: location.name,
		stem: location.stem,
		remoteSize: location.size ?? null,
		remoteLastModified: location.lastModified ? location.lastModified.toISOString() : null,

		// the metadata, flattened for convenience
		type: meta.type,
		title: meta.title,
		titles: meta.titles,
		created: orNull(meta.created),
		createdIso: isoOrNull(meta.created),
		modified: orNull(meta.modified),
		modifiedIso: isoOrNull(meta.modified),
		sizeBytes: meta.sizeBytes,
		pageCount: meta.pageCount,
		pageSize: meta.pageSize,
		customWidthMm: orNull(meta.customWidthMm),
		customHeightMm: orNull(meta.customHeightMm),
		orientation: meta.orientation,
		pageType: meta.pageType,
		grid: {
			pattern: meta.grid.pattern,
			patternColor: meta.grid.patternColor,
			spacing: meta.grid.spacing,
			accentColor: meta.grid.accentColor,
			params: meta.grid.params,
			colors: meta.grid.colors,
		},
		paperColor: meta.paperColor,
		pens: meta.pens,
		globals: {
			theme: meta.globals.theme,
			fingerDraws: meta.globals.fingerDraws,
			detectShapes: meta.globals.detectShapes,
		},
		appVersion: meta.appVersion,
		formatVersion: meta.formatVersion,
		extensions: meta.extensions,

		// and the decrypted metadata itself, whole
		metadata: meta,
	};
}