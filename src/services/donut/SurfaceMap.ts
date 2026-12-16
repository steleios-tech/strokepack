import type { Vector3 } from "../../domain/types.ts";
import { ValidationError } from "../../domain/validation.ts";

/** A point of the flat strip: `u` in [0, width), `v` in [-height/2, height/2]. */
export interface FlatPoint {
	/** Around the sphere's axis; wraps at `width`. */
	readonly u: number;
	/** Up the sphere: 0 on the equator, the two edges are the poles. */
	readonly v: number;
}

export type Pole = "north" | "south";

const TURN = 2 * Math.PI;
/** How far a given point may be off its surface. */
const SURFACE_TOLERANCE = 1e-9;
/** Nearer than this to a pole's circle counts as on it; characters stay 10x further away. */
const POLE_TOLERANCE = 1e-14;

const finite = (p: readonly number[], size: number): boolean =>
	p.length === size && p.every(Number.isFinite);
const turn = (angle: number): number => {
	const a = angle % TURN;
	const b = a < 0 ? a + TURN : a;
	return b >= TURN ? 0 : b; // a tiny negative angle rounds up to a full turn
};

/**
 * Matches points one to one between the unit sphere, a donut of the same
 * area and a flat strip of the same area, in every direction. Area is kept
 * at every point, not just in total (formal/Formal/PointMatch.lean: match_iff,
 * area_everywhere).
 *
 * Every step is a standard transformation:
 *  - sphere to strip: Lambert's cylindrical equal-area projection, scaled to
 *    u = r * longitude, v = πR * z;
 *  - strip to donut: the usual torus parametrisation, with ring angle v / R
 *    and tube angle t, where t + (r/R) sin t = longitude. That is Kepler's
 *    equation with a plus sign, solved by Newton's method with bisection as
 *    a safeguard. It makes up for the donut being wider outside than inside;
 *  - similarity: the spherical law of cosines.
 *
 * A pole is one point of the sphere but a whole edge of the strip, and both
 * edges are the same circle of the donut. Nothing can undo that from the
 * coordinates alone, so callers say which direction or pole they mean.
 */
export class SurfaceMap {
	/** Distance from the donut's centre to the middle of its tube. */
	readonly ringRadius: number;
	readonly tubeRadius: number;
	readonly width: number;
	readonly height: number;
	private readonly e: number;

	/**
	 * @param ratio ring radius / tube radius, above 1: larger means a wider
	 * hole and a thinner tube. The default is the donut with ring radius 1.
	 */
	constructor(ratio = Math.PI) {
		if (!Number.isFinite(ratio) || ratio <= 1 || ratio > 1e6) {
			throw new ValidationError("ratio must be above 1 and at most 1000000");
		}
		// Area 4π²Rr = 4π, so Rr = 1/π.
		this.tubeRadius = Math.sqrt(1 / (Math.PI * ratio));
		this.ringRadius = this.tubeRadius * ratio;
		this.width = TURN * this.tubeRadius;
		this.height = TURN * this.ringRadius;
		this.e = 1 / ratio;
	}

	/**
	 * @param poleLongitude the direction to keep for a pole, in radians. A
	 * `|` stroke, for example, keeps its plane's angle. Ignored elsewhere.
	 */
	sphereToFlat(p: Vector3, poleLongitude?: number): FlatPoint {
		if (!finite(p, 3) || Math.abs(Math.hypot(...p) - 1) > SURFACE_TOLERANCE) {
			throw new ValidationError("point is not on the unit sphere");
		}
		const [x, y, z] = p;
		let longitude = Math.atan2(y, x);
		if (Math.hypot(x, y) < POLE_TOLERANCE) {
			if (poleLongitude === undefined || !Number.isFinite(poleLongitude)) {
				throw new ValidationError("a pole needs a longitude to keep");
			}
			longitude = poleLongitude;
		}
		const clamped = Math.max(-1, Math.min(1, z));
		return {
			u: turn(longitude) * this.tubeRadius,
			v: (clamped * this.height) / 2,
		};
	}

	flatToSphere(p: FlatPoint): Vector3 {
		const { longitude, z } = this.read(p);
		const c = Math.sqrt((1 - z) * (1 + z));
		return [c * Math.cos(longitude), c * Math.sin(longitude), z];
	}

	flatToDonut(p: FlatPoint): Vector3 {
		const { longitude, z } = this.read(p);
		const ring = Math.PI * z;
		const tube = this.tubeAngle(longitude);
		const reach = this.ringRadius + this.tubeRadius * Math.cos(tube);
		return [
			reach * Math.cos(ring),
			reach * Math.sin(ring),
			this.tubeRadius * Math.sin(tube),
		];
	}

	/** @param pole which pole a point on the shared circle means. Ignored elsewhere. */
	donutToFlat(p: Vector3, pole?: Pole): FlatPoint {
		if (!finite(p, 3)) throw new ValidationError("point must be finite");
		const [x, y, h] = p;
		const out = Math.hypot(x, y) - this.ringRadius;
		const off = Math.abs(Math.hypot(out, h) - this.tubeRadius);
		if (off > SURFACE_TOLERANCE * this.tubeRadius) {
			throw new ValidationError("point is not on this donut");
		}
		const tube = Math.atan2(h, out);
		let z = Math.atan2(y, x) / Math.PI;
		if (1 - Math.abs(z) < POLE_TOLERANCE) {
			if (pole !== "north" && pole !== "south") {
				throw new ValidationError("both poles are here: say which one");
			}
			z = pole === "north" ? 1 : -1;
		}
		return {
			u: turn(tube + this.e * Math.sin(tube)) * this.tubeRadius,
			v: (z * this.height) / 2,
		};
	}

	sphereToDonut(p: Vector3, poleLongitude?: number): Vector3 {
		return this.flatToDonut(this.sphereToFlat(p, poleLongitude));
	}

	donutToSphere(p: Vector3, pole?: Pole): Vector3 {
		return this.flatToSphere(this.donutToFlat(p, pole));
	}

	/**
	 * The sphere's own similarity (dot product) of two flat points. Use this,
	 * not the distance on the strip: a flat map cannot keep distances.
	 */
	similarity(a: FlatPoint, b: FlatPoint): number {
		const p = this.read(a);
		const q = this.read(b);
		return (
			Math.sqrt((1 - p.z) * (1 + p.z) * (1 - q.z) * (1 + q.z)) *
				Math.cos(p.longitude - q.longitude) +
			p.z * q.z
		);
	}

	private read({ u, v }: FlatPoint): { longitude: number; z: number } {
		const z = (2 * v) / this.height;
		if (!finite([u, v], 2) || u < 0 || u >= this.width || Math.abs(z) > 1) {
			throw new ValidationError("point is not on the strip");
		}
		return { longitude: u / this.tubeRadius, z };
	}

	/** Solves t + e sin t = longitude: Newton steps kept inside a shrinking bracket. */
	private tubeAngle(longitude: number): number {
		let low = longitude - this.e;
		let high = longitude + this.e;
		let t = longitude;
		for (let i = 0; i < 100; i++) {
			const miss = t + this.e * Math.sin(t) - longitude;
			if (miss === 0) return t;
			if (miss > 0) high = t;
			else low = t;
			const newton = t - miss / (1 + this.e * Math.cos(t));
			const next =
				newton > low && newton < high ? newton : low + (high - low) / 2;
			if (Math.abs(next - t) <= Number.EPSILON * Math.max(1, Math.abs(t))) {
				return next;
			}
			t = next;
		}
		return t;
	}
}
