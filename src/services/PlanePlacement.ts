import type { Plane, Vector3 } from "../domain/types.ts";
import { isScalarValue, MAX_CODE_POINT } from "../domain/unicode.ts";
import { ValidationError } from "../domain/validation.ts";
import { SphereGeometry } from "./SphereGeometry.ts";

/**
 * Each language plane's own alphabet: its main Unicode range. Characters in
 * it get 80% of the half circle, so letters of one alphabet spread out;
 * everything else on that plane is packed into 10% at either end.
 */
export const MAIN_RANGES: Readonly<Record<string, readonly [number, number]>> =
	{
		latin: [0x41, 0x7a], // A-Z, [\]^_`, a-z
		hi: [0x0900, 0x097f],
		ru: [0x0400, 0x04ff],
		ja: [0x3040, 0x30ff],
		zh: [0x4e00, 0x9fff],
		ar: [0x0600, 0x06ff],
		ur: [0x0600, 0x06ff],
		el: [0x0370, 0x03ff],
		he: [0x0590, 0x05ff],
		ko: [0xac00, 0xd7af],
		th: [0x0e00, 0x0e7f],
		bn: [0x0980, 0x09ff],
		ta: [0x0b80, 0x0bff],
		te: [0x0c00, 0x0c7f],
		gu: [0x0a80, 0x0aff],
		pa: [0x0a00, 0x0a7f],
		am: [0x1200, 0x137f],
		zgh: [0x2d30, 0x2d7f],
		fa: [0x0600, 0x06ff],
		uk: [0x0400, 0x04ff],
		kn: [0x0c80, 0x0cff],
		ml: [0x0d00, 0x0d7f],
		or: [0x0b00, 0x0b7f],
		si: [0x0d80, 0x0dff],
		my: [0x1000, 0x109f],
		km: [0x1780, 0x17ff],
		lo: [0x0e80, 0x0eff],
		ka: [0x10a0, 0x10ff],
		hy: [0x0530, 0x058f],
		bo: [0x0f00, 0x0fff],
		dv: [0x0780, 0x07bf],
		chr: [0x13a0, 0x13ff],
		arc: [0x0700, 0x074f], // Syriac; Imperial Aramaic sits above it
	};
const WHOLE: readonly [number, number] = [0, MAX_CODE_POINT];
const LOW = 0.1;
const HIGH = 0.9;
const ANGLE_TOLERANCE = 1e-9;

/**
 * Option 3: a character is one point on its plane. Longitude = the plane's
 * angle (the language); latitude = the character's place in that plane's
 * alphabet, strictly increasing in the code point, so (plane, code point)
 * <-> point is one-to-one and `locate` inverts `pointFor` exactly.
 * Latitudes stay strictly inside (-90°, 90°): the poles, which every plane
 * shares, are never used.
 */
export class PlanePlacement {
	constructor(
		private readonly planes: readonly Plane[],
		private readonly geometry = new SphereGeometry(),
	) {}

	rangeFor(plane: Plane): readonly [number, number] {
		if (plane.kind !== "language" || plane.code === "und") return WHOLE;
		return MAIN_RANGES[plane.code] ?? MAIN_RANGES.latin ?? WHOLE;
	}

	/** Fraction along the half circle, strictly inside (0, 1). */
	fraction(plane: Plane, codePoint: number): number {
		if (!isScalarValue(codePoint)) {
			throw new ValidationError(`${codePoint} is not a Unicode scalar value`);
		}
		const [lo, hi] = this.rangeFor(plane);
		if (codePoint < lo) return (LOW * (codePoint + 1)) / (lo + 1);
		if (codePoint > hi) {
			return HIGH + ((1 - HIGH) * (codePoint - hi)) / (MAX_CODE_POINT - hi + 1);
		}
		return LOW + ((HIGH - LOW) * (codePoint - lo + 0.5)) / (hi - lo + 1);
	}

	/** Latitude in radians, strictly inside (-pi/2, pi/2). */
	latitude(plane: Plane, codePoint: number): number {
		return Math.PI * (this.fraction(plane, codePoint) - 0.5);
	}

	pointFor(plane: Plane, codePoint: number): Vector3 {
		return this.geometry.pointOnPlane(
			plane.planeAngle,
			this.latitude(plane, codePoint),
		);
	}

	/** Inverse of pointFor: which plane and code point a point stands for. */
	locate(point: Vector3): { plane: Plane; codePoint: number } {
		const [x, y, z] = point;
		if (![x, y, z].every(Number.isFinite)) {
			throw new ValidationError("point must be finite");
		}
		const horizontal = Math.hypot(x, y);
		if (horizontal < 1e-12) {
			throw new ValidationError("the poles are shared by every plane");
		}
		// Used points have cos(latitude) > 0, so longitude = plane angle in [0, pi).
		const longitude = Math.atan2(y, x);
		const plane = this.planes.find(
			(p) => Math.abs(p.planeAngle - longitude) < ANGLE_TOLERANCE,
		);
		if (!plane) {
			throw new ValidationError("point is not on any plane's used half circle");
		}
		const f = Math.atan2(z, horizontal) / Math.PI + 0.5;
		const [lo, hi] = this.rangeFor(plane);
		let codePoint: number;
		if (f < LOW) codePoint = (f * (lo + 1)) / LOW - 1;
		else if (f > HIGH) {
			codePoint = hi + ((f - HIGH) * (MAX_CODE_POINT - hi + 1)) / (1 - HIGH);
		} else codePoint = lo - 0.5 + ((f - LOW) * (hi - lo + 1)) / (HIGH - LOW);
		const rounded = Math.round(codePoint) + 0; // + 0 turns -0 into 0
		if (!isScalarValue(rounded)) {
			throw new ValidationError("point is not a Unicode code point");
		}
		return { plane, codePoint: rounded };
	}
}
