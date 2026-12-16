import { describe, expect, test } from "bun:test";
import type { Plane, Vector3 } from "../src/domain/types.ts";
import { ValidationError } from "../src/domain/validation.ts";
import { SurfaceMap } from "../src/services/donut/SurfaceMap.ts";
import { PlanePlacement } from "../src/services/PlanePlacement.ts";
import { dot, SphereGeometry } from "../src/services/SphereGeometry.ts";
import { TernaryStrokeEncoder } from "../src/services/TernaryStrokeEncoder.ts";
import { planes, random } from "./helpers.ts";

const RATIOS = [1.001, Math.SQRT2, Math.PI, 100];
const NORTH: Vector3 = [0, 0, 1];
const SOUTH: Vector3 = [0, 0, -1];
const gap = (a: readonly number[], b: readonly number[]) =>
	Math.hypot(...a.map((x, i) => x - (b[i] as number)));

const next = random(5);
const randomPoint = (): Vector3 => {
	const z = 1 - 2 * next();
	const l = 2 * Math.PI * next();
	const c = Math.sqrt(1 - z * z);
	return [c * Math.cos(l), c * Math.sin(l), z];
};

describe.each(RATIOS)("ratio %p", (ratio) => {
	const map = new SurfaceMap(ratio);

	test("all three surfaces have the sphere's area", () => {
		expect(map.width * map.height).toBeCloseTo(4 * Math.PI, 10);
		expect(4 * Math.PI ** 2 * map.ringRadius * map.tubeRadius).toBeCloseTo(
			4 * Math.PI,
			10,
		);
	});

	test("every leg converts back to the same point", () => {
		for (let i = 0; i < 5_000; i++) {
			const p = randomPoint();
			const flat = map.sphereToFlat(p);
			const donut = map.sphereToDonut(p);
			expect(gap(map.flatToSphere(flat), p)).toBeLessThan(1e-12);
			expect(gap(map.donutToSphere(donut), p)).toBeLessThan(1e-12);
			const again = map.donutToFlat(donut);
			const du = Math.abs(again.u - flat.u);
			expect(Math.min(du, map.width - du)).toBeLessThan(1e-12);
			expect(Math.abs(again.v - flat.v)).toBeLessThan(1e-12 * map.height);
		}
	});

	test("area is kept at every point of the donut, not just in total", () => {
		const h = 1e-5;
		for (let i = 0; i < 300; i++) {
			const u = map.width * (0.01 + 0.98 * next());
			const v = map.height * (next() - 0.5) * 0.98;
			const at = (du: number, dv: number) =>
				map.flatToDonut({ u: u + du * map.width, v: v + dv * map.height });
			const side = (a: Vector3, b: Vector3, length: number) =>
				a.map((x, k) => (x - (b[k] as number)) / (2 * h * length));
			const a = side(at(h, 0), at(-h, 0), map.width);
			const b = side(at(0, h), at(0, -h), map.height);
			const area = Math.sqrt(dot(a, a) * dot(b, b) - dot(a, b) ** 2);
			expect(Math.abs(area - 1)).toBeLessThan(1e-3);
		}
	});

	test("similarity from flat points is the sphere's dot product", () => {
		for (let i = 0; i < 2_000; i++) {
			const p = randomPoint();
			const q = randomPoint();
			const s = map.similarity(map.sphereToFlat(p), map.sphereToFlat(q));
			expect(Math.abs(s - dot(p, q))).toBeLessThan(1e-12);
		}
	});
});

describe("poles", () => {
	const map = new SurfaceMap();

	test("keep the direction they are given, and come back", () => {
		for (const [p, pole] of [
			[NORTH, "north"],
			[SOUTH, "south"],
		] as const) {
			for (const longitude of [0, 1, 4]) {
				const flat = map.sphereToFlat(p, longitude);
				expect(flat.u).toBeCloseTo(longitude * map.tubeRadius, 12);
				const donut = map.flatToDonut(flat);
				expect(map.donutToFlat(donut, pole).u).toBeCloseTo(flat.u, 12);
				expect(gap(map.donutToSphere(donut, pole), p)).toBeLessThan(1e-12);
			}
		}
	});

	test("are refused when it is unclear which point is meant", () => {
		expect(() => map.sphereToFlat(NORTH)).toThrow(ValidationError);
		expect(() => map.sphereToFlat(NORTH, Number.NaN)).toThrow(ValidationError);
		const shared = map.sphereToDonut(SOUTH, 1);
		expect(gap(shared, map.sphereToDonut(NORTH, 1))).toBeLessThan(1e-12);
		expect(() => map.donutToFlat(shared)).toThrow(ValidationError);
	});
});

describe("strokepack points", () => {
	const map = new SurfaceMap();

	test("all 49 x 3 plane and stroke pairs stay apart and come back", () => {
		const geometry = new SphereGeometry();
		const encoder = new TernaryStrokeEncoder();
		const seen: Vector3[] = [];
		for (const plane of planes) {
			for (const stroke of ["\\", "|", "/"] as const) {
				const p = geometry.pointOnPlane(
					plane.planeAngle,
					encoder.slopeOf(stroke),
				);
				// cos 90° is 6e-17 in floating point: this is the pole.
				const donut = map.sphereToDonut(p, plane.planeAngle);
				for (const other of seen)
					expect(gap(donut, other)).toBeGreaterThan(0.01);
				seen.push(donut);
				const flat = map.donutToFlat(donut, "north");
				const l = flat.u / map.tubeRadius;
				const angle = stroke === "\\" ? l - Math.PI : l;
				expect(Math.abs(angle - plane.planeAngle)).toBeLessThan(1e-12);
				expect(gap(map.flatToSphere(flat), p)).toBeLessThan(1e-12);
			}
		}
		expect(seen).toHaveLength(147);
	});

	test("characters come back from the donut as the same plane and code point", () => {
		const placement = new PlanePlacement(planes);
		// All of ASCII, the last two code points, and a sweep of the rest.
		const points = Array.from({ length: 128 }, (_, cp) => cp);
		points.push(0x10fffe, 0x10ffff);
		for (let cp = 128; cp < 0x110000; cp += 4_999) {
			if (cp < 0xd800 || cp > 0xdfff) points.push(cp);
		}
		for (const plane of planes) {
			for (const codePoint of points) {
				const donut = map.sphereToDonut(placement.pointFor(plane, codePoint));
				const back = placement.locate(map.donutToSphere(donut));
				expect(back.codePoint).toBe(codePoint);
				expect(back.plane.code).toBe((plane as Plane).code);
			}
		}
	});
});

describe("refuses", () => {
	const map = new SurfaceMap();

	test.each([1, 0, -2, 1e7, Number.NaN, Number.POSITIVE_INFINITY])(
		"ratio %p",
		(ratio) => {
			expect(() => new SurfaceMap(ratio)).toThrow(ValidationError);
		},
	);

	test("points off the surface", () => {
		for (const p of [
			[0, 0, 0],
			[1, 1, 0],
			[Number.NaN, 0, 1],
			[1, 0],
		]) {
			const point = p as unknown as Vector3;
			expect(() => map.sphereToFlat(point)).toThrow(ValidationError);
			expect(() => map.donutToFlat(point)).toThrow(ValidationError);
		}
		for (const p of [
			{ u: -0.1, v: 0 },
			{ u: map.width, v: 0 },
			{ u: 0, v: map.height },
			{ u: Number.NaN, v: 0 },
		]) {
			expect(() => map.flatToSphere(p)).toThrow(ValidationError);
			expect(() => map.flatToDonut(p)).toThrow(ValidationError);
		}
	});
});
