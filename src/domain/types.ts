import type { CharClass } from "./unicode.ts";

export type Vector3 = readonly [number, number, number];

export type Stroke = "\\" | "|" | "/";

/** Language planes hold letters/marks/digits; the others are shared. */
export type PlaneKind = CharClass;

export interface LanguageInput {
	readonly code: string;
	readonly name: string;
}

export interface CharEmbedding {
	readonly codePoint: number;
	readonly char: string;
	readonly ternary: string;
	readonly strokes: string;
	readonly embedding: readonly number[];
}

export interface Plane {
	readonly code: string;
	readonly name: string;
	readonly kind: PlaneKind;
	readonly planeAngle: number;
	readonly normal: Vector3;
}

export interface SeedResult {
	readonly planes: number;
	readonly characters: number;
}
