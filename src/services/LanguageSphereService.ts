import type { CharEmbedding, Plane, PlaneKind } from "../domain/types.ts";
import { classify, formatCodePoint } from "../domain/unicode.ts";
import { ValidationError, validateLanguages } from "../domain/validation.ts";
import { SphereGeometry } from "./SphereGeometry.ts";
import { STROKE_COUNT, TernaryStrokeEncoder } from "./TernaryStrokeEncoder.ts";

export const CHAR_DIMENSIONS = STROKE_COUNT * 3; // 39

/** Planes shared by every language, after the language planes. */
export const SHARED_PLANES: readonly {
	code: string;
	name: string;
	kind: PlaneKind;
}[] = [
	{ code: "special", name: "Special characters", kind: "special" },
	{ code: "emoji", name: "Emoji", kind: "emoji" },
	{ code: "math", name: "Mathematical symbols", kind: "math" },
];

/**
 * One plane per language (letters, marks, digits) plus shared planes for
 * special characters, emoji and math. A character's 13 strokes become 13 3D
 * unit vectors at their slopes on its plane, concatenated and scaled by
 * 1/sqrt(13) so the 39D embedding has unit length.
 */
export class LanguageSphereService {
	constructor(
		private readonly geometry = new SphereGeometry(),
		private readonly encoder = new TernaryStrokeEncoder(),
	) {}

	build(input: unknown): Plane[] {
		const specs = [
			...validateLanguages(input).map((l) => ({
				...l,
				kind: "language" as PlaneKind,
			})),
			...SHARED_PLANES,
		];
		return specs.map((spec, index) => {
			const planeAngle = this.geometry.planeAngle(index, specs.length);
			return {
				code: spec.code,
				name: spec.name,
				kind: spec.kind,
				planeAngle,
				normal: this.geometry.normal(planeAngle),
			};
		});
	}

	/** The plane a character sits on when written in `languageCode`. */
	planeFor(
		planes: readonly Plane[],
		languageCode: string,
		codePoint: number,
	): Plane {
		const kind = classify(codePoint);
		const code = kind === "language" ? languageCode : kind;
		const plane = planes.find((p) => p.code === code && p.kind === kind);
		if (!plane) {
			throw new ValidationError(`no ${kind} plane for ${JSON.stringify(code)}`);
		}
		return plane;
	}

	embedCharacter(plane: Plane, codePoint: number): CharEmbedding {
		const kind = classify(codePoint);
		if (kind !== plane.kind) {
			throw new ValidationError(
				`${formatCodePoint(codePoint)} is a ${kind} character, not on the ${plane.code} plane`,
			);
		}
		const strokes = this.encoder.toStrokes(codePoint);
		const scale = 1 / Math.sqrt(STROKE_COUNT);
		const embedding = strokes.flatMap((stroke) =>
			this.geometry
				.pointOnPlane(plane.planeAngle, this.encoder.slopeOf(stroke))
				.map((x) => x * scale),
		);
		return {
			codePoint,
			char: String.fromCodePoint(codePoint),
			ternary: this.encoder.toTernary(codePoint),
			strokes: strokes.join(""),
			embedding,
		};
	}
}
