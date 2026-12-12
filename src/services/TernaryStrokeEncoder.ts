import type { Stroke } from "../domain/types.ts";
import { formatCodePoint, isScalarValue } from "../domain/unicode.ts";
import { ValidationError } from "../domain/validation.ts";

/** 3^13 = 1,594,323 > 1,114,112 code points, so 13 digits cover all Unicode. */
export const STROKE_COUNT = 13;

/** Digit -> stroke: 0 = '\', 1 = '|', 2 = '/'. */
const STROKES: readonly Stroke[] = ["\\", "|", "/"];

/** Stroke -> slope angle on its plane, in radians. */
const SLOPE: Readonly<Record<Stroke, number>> = {
	"\\": (3 * Math.PI) / 4, // 135 deg
	"|": Math.PI / 2, // 90 deg
	"/": Math.PI / 4, // 45 deg
};

/** Encodes a Unicode code point as 13 base-3 digits drawn as strokes. */
export class TernaryStrokeEncoder {
	toTernary(codePoint: number): string {
		if (!isScalarValue(codePoint)) {
			throw new ValidationError(
				`${Number.isInteger(codePoint) && codePoint >= 0 ? formatCodePoint(codePoint) : String(codePoint)} is not a Unicode scalar value`,
			);
		}
		return codePoint.toString(3).padStart(STROKE_COUNT, "0");
	}

	toStrokes(codePoint: number): Stroke[] {
		return [...this.toTernary(codePoint)].map(
			(digit) => STROKES[Number(digit)] as Stroke,
		);
	}

	slopeOf(stroke: Stroke): number {
		return SLOPE[stroke];
	}
}
