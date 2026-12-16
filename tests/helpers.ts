import languages from "../config/languages.json";
import { DonutCoordinates } from "../src/services/donut/DonutCoordinates.ts";
import { LanguageSphereService } from "../src/services/LanguageSphereService.ts";
import { SphereGeometry } from "../src/services/SphereGeometry.ts";
import { TernaryStrokeEncoder } from "../src/services/TernaryStrokeEncoder.ts";

export const planes = new LanguageSphereService().build(languages);
export const coordinates = new DonutCoordinates(planes);
const geometry = new SphereGeometry();
const encoder = new TernaryStrokeEncoder();

/** A word's 3D sphere vectors rotated onto plane 0, built without any donut scoring. */
const vectors = (addresses: readonly number[]): number[][] =>
	addresses.map((address) => {
		const { codePoint } = DonutCoordinates.locate(address);
		return encoder
			.toStrokes(codePoint)
			.flatMap((s) => [...geometry.pointOnPlane(0, encoder.slopeOf(s))]);
	});

/** The cosine of two words' lined-up sphere vectors, in floating point. */
export function alignedCosine(
	p: readonly number[],
	q: readonly number[],
): number {
	const a = vectors(p);
	const b = vectors(q);
	let sum = 0;
	for (let i = 0; i < Math.min(a.length, b.length); i++) {
		a[i]?.forEach((x, j) => {
			sum += x * (b[i]?.[j] ?? Number.NaN);
		});
	}
	return sum / (13 * Math.sqrt(p.length * q.length));
}

/** Seeded generator (mulberry32), so failures repeat. */
export function random(seed: number): () => number {
	let s = seed;
	return () => {
		s = (s + 0x6d2b79f5) | 0;
		let t = Math.imul(s ^ (s >>> 15), 1 | s);
		t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
		return ((t ^ (t >>> 14)) >>> 0) / 2 ** 32;
	};
}
