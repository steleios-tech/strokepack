import type { Vector3 } from "../domain/types.ts";

/** The vertical axis every language plane contains (the shared '|' direction). */
export const SHARED_AXIS: Vector3 = [0, 0, 1];

/**
 * Planes through the sphere's centre, each rotated around the vertical axis.
 * Plane k of n has angle pi * k / n, so planes are evenly spread in [0, pi).
 */
export class SphereGeometry {
	planeAngle(index: number, total: number): number {
		if (!Number.isInteger(total) || total < 1) {
			throw new RangeError("total must be a positive integer");
		}
		if (!Number.isInteger(index) || index < 0 || index >= total) {
			throw new RangeError("index must be an integer in [0, total)");
		}
		return (Math.PI * index) / total;
	}

	/** Horizontal in-plane direction u; the other in-plane direction is SHARED_AXIS. */
	planeDirection(planeAngle: number): Vector3 {
		return [Math.cos(planeAngle), Math.sin(planeAngle), 0];
	}

	/** Unit normal = u x SHARED_AXIS. */
	normal(planeAngle: number): Vector3 {
		return [Math.sin(planeAngle), -Math.cos(planeAngle), 0];
	}

	/** Unit vector on the plane's great circle at the given slope angle. */
	pointOnPlane(planeAngle: number, slope: number): Vector3 {
		const [ux, uy] = this.planeDirection(planeAngle);
		const c = Math.cos(slope);
		return [c * ux, c * uy, Math.sin(slope)];
	}
}

export function dot(a: readonly number[], b: readonly number[]): number {
	if (a.length !== b.length) {
		throw new RangeError("vectors must have the same length");
	}
	return a.reduce((sum, value, i) => sum + value * (b[i] as number), 0);
}

export function norm(v: readonly number[]): number {
	return Math.sqrt(dot(v, v));
}

/** Formats a vector as pgvector text input, e.g. "[1,0,0]". */
export function toPgVector(v: readonly number[]): string {
	if (v.length === 0 || !v.every(Number.isFinite)) {
		throw new RangeError("vector must be non-empty and finite");
	}
	return `[${v.join(",")}]`;
}
