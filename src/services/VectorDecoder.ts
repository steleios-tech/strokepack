import type { Plane, PlaneKind, Stroke } from "../domain/types.ts";
import { classify, formatCodePoint, isWritable } from "../domain/unicode.ts";
import { ValidationError } from "../domain/validation.ts";
import { CHAR_DIMENSIONS } from "./LanguageSphereService.ts";
import { STROKE_COUNT } from "./TernaryStrokeEncoder.ts";
import {
	MAX_WORD_LENGTH,
	WORD_DIMENSIONS,
	WordEmbeddingService,
} from "./WordEmbeddingService.ts";

const TOLERANCE = 1e-6;
const HALF_SQRT2 = Math.SQRT1_2;
const DIGIT: Readonly<Record<Stroke, number>> = { "\\": 0, "|": 1, "/": 2 };

export interface DecodedSlot {
	readonly char: string;
	readonly codePoint: number;
	readonly strokes: string;
	readonly plane: string;
	readonly kind: PlaneKind;
	/** The plane's slope (rotation about the shared vertical axis), radians. */
	readonly planeAngle: number;
}

export interface DecodedWord {
	readonly text: string;
	/** The language plane of the word's letters; null if it has none (e.g. only emoji). */
	readonly language: string | null;
	readonly slots: readonly DecodedSlot[];
}

/**
 * Reads a word vector back into text and language. The language is the
 * slope of the plane the letters lie on: every '/' or '\' stroke points
 * along its plane's horizontal direction (cos a, sin a), so its x/y part
 * fixes the plane angle a. '|' strokes are vertical on every plane and carry
 * no plane information. Anything that is not exactly a valid embedding is
 * rejected (fails closed), including a final re-embedding check.
 */
export class VectorDecoder {
	constructor(private readonly planes: readonly Plane[]) {
		if (planes.length === 0) {
			throw new ValidationError("at least one plane is required");
		}
	}

	decode(vector: unknown): DecodedWord {
		const v = this.validateShape(vector);
		const length = this.wordLength(v);
		const scale = 1 / Math.sqrt(STROKE_COUNT * length);

		const slots: DecodedSlot[] = [];
		for (let slot = 0; slot < length; slot++) {
			slots.push(this.decodeSlot(v, slot, scale));
		}

		const languages = new Set(
			slots.filter((s) => s.kind === "language").map((s) => s.plane),
		);
		if (languages.size > 1) {
			throw new ValidationError(
				`letters lie on more than one language plane (${[...languages].join(", ")})`,
			);
		}
		const language = [...languages][0] ?? null;
		const text = slots.map((s) => s.char).join("");
		this.assertReembeds(v, text, language);
		return { text, language, slots };
	}

	private validateShape(vector: unknown): number[] {
		if (!Array.isArray(vector) || vector.length !== WORD_DIMENSIONS) {
			throw new ValidationError(
				`vector must be an array of ${WORD_DIMENSIONS} numbers`,
			);
		}
		if (!vector.every((x) => typeof x === "number" && Number.isFinite(x))) {
			throw new ValidationError("vector must contain only finite numbers");
		}
		return vector as number[];
	}

	/** Used slots must be a non-empty prefix; everything after is zero. */
	private wordLength(v: readonly number[]): number {
		const used = (slot: number) =>
			v
				.slice(slot * CHAR_DIMENSIONS, (slot + 1) * CHAR_DIMENSIONS)
				.some((x) => Math.abs(x) > TOLERANCE);
		let length = 0;
		while (length < MAX_WORD_LENGTH && used(length)) length++;
		if (length === 0) {
			throw new ValidationError("vector is empty");
		}
		for (let slot = length; slot < MAX_WORD_LENGTH; slot++) {
			if (used(slot)) {
				throw new ValidationError(`slot ${slot} is used after an empty slot`);
			}
		}
		return length;
	}

	private decodeSlot(
		v: readonly number[],
		slot: number,
		scale: number,
	): DecodedSlot {
		let plane: Plane | null = null;
		const strokes: Stroke[] = [];
		for (let j = 0; j < STROKE_COUNT; j++) {
			const at = slot * CHAR_DIMENSIONS + j * 3;
			const x = (v[at] ?? 0) / scale;
			const y = (v[at + 1] ?? 0) / scale;
			const z = (v[at + 2] ?? 0) / scale;
			if (Math.abs(x) < TOLERANCE && Math.abs(y) < TOLERANCE) {
				if (Math.abs(z - 1) > TOLERANCE) {
					throw new ValidationError(
						`slot ${slot} stroke ${j} is not a valid slope`,
					);
				}
				strokes.push("|");
				continue;
			}
			if (Math.abs(z - HALF_SQRT2) > TOLERANCE) {
				throw new ValidationError(
					`slot ${slot} stroke ${j} is not a valid slope`,
				);
			}
			const match = this.matchPlane(x, y, plane);
			if (!match) {
				throw new ValidationError(
					`slot ${slot} stroke ${j} does not lie on ${plane ? `the ${plane.code} plane` : "any configured plane"}`,
				);
			}
			plane = match.plane;
			strokes.push(match.stroke);
		}
		if (!plane) {
			// Only U+C29E9 is all '|', and it is unassigned: no plane can be read.
			throw new ValidationError(`slot ${slot} has no '/' or '\\' stroke`);
		}
		const codePoint = strokes.reduce((acc, s) => acc * 3 + DIGIT[s], 0);
		if (!isWritable(codePoint)) {
			throw new ValidationError(`slot ${slot} is not a writable character`);
		}
		const kind = classify(codePoint);
		if (kind !== plane.kind) {
			throw new ValidationError(
				`slot ${slot}: ${formatCodePoint(codePoint)} is a ${kind} character but lies on the ${plane.code} plane`,
			);
		}
		return {
			char: String.fromCodePoint(codePoint),
			codePoint,
			strokes: strokes.join(""),
			plane: plane.code,
			kind,
			planeAngle: plane.planeAngle,
		};
	}

	/** (x, y) must be ±(√2/2)(cos a, sin a) for a configured plane angle a. */
	private matchPlane(
		x: number,
		y: number,
		required: Plane | null,
	): { plane: Plane; stroke: Stroke } | null {
		for (const plane of required ? [required] : this.planes) {
			const c = Math.cos(plane.planeAngle);
			const s = Math.sin(plane.planeAngle);
			const along = x * c + y * s;
			const across = -x * s + y * c;
			if (
				Math.abs(across) < TOLERANCE &&
				Math.abs(Math.abs(along) - HALF_SQRT2) < TOLERANCE
			) {
				return { plane, stroke: along > 0 ? "/" : "\\" };
			}
		}
		return null;
	}

	private assertReembeds(
		v: readonly number[],
		text: string,
		language: string | null,
	): void {
		const anyLanguage = this.planes.find((p) => p.kind === "language")?.code;
		const code = language ?? anyLanguage;
		if (!code) {
			throw new ValidationError("no language plane configured");
		}
		const expected = new WordEmbeddingService(this.planes, code).embed(
			text,
		).embedding;
		if (
			expected.some((x, i) => Math.abs(x - (v[i] ?? Number.NaN)) > TOLERANCE)
		) {
			throw new ValidationError("vector is not an exact word embedding");
		}
	}
}
