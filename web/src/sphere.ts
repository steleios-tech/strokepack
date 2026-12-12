import languages from "../../config/languages.json";
import type { Plane, Stroke, Vector3 } from "../../src/domain/types.ts";
import { ValidationError } from "../../src/domain/validation.ts";
import { LanguageSphereService } from "../../src/services/LanguageSphereService.ts";
import { PlanePlacement } from "../../src/services/PlanePlacement.ts";
import {
	SCRIPT_LANGUAGE_CODES,
	ScriptPlaneResolver,
	scriptContextFor,
} from "../../src/services/ScriptPlaneResolver.ts";
import { SphereGeometry } from "../../src/services/SphereGeometry.ts";
import { STROKE_COUNT } from "../../src/services/TernaryStrokeEncoder.ts";
import { type Cell, TritLattice } from "../../src/services/TritLattice.ts";

/** Most characters animated on the sphere. */
export const MAX_TRACE = 200;

export interface StrokeStep {
	stroke: Stroke;
	/** Unit vector on the plane's great circle at the stroke's slope. */
	point: Vector3;
}

export interface CharTrace {
	char: string;
	codePoint: number;
	plane: Plane;
	planeIndex: number;
	strokes: StrokeStep[];
	/** Mean of the 13 stroke vectors: the character's direction, inside the sphere. */
	mean: Vector3;
	/** One point per character: longitude = plane, latitude = place in its alphabet. */
	place: Vector3;
	/** One cell per character in the 243 x 81 x 81 grid. */
	cell: Cell;
}

/**
 * What a text looks like on the sphere, computed with the same
 * LanguageSphereService that fills the database, so the picture is the
 * stored embedding, not an illustration of it.
 */
export class SphereModel {
	readonly planes: readonly Plane[];
	readonly placement: PlanePlacement;
	readonly lattice = new TritLattice();

	constructor(
		config: unknown = languages,
		private readonly service = new LanguageSphereService(),
	) {
		this.planes = service.build(config);
		this.placement = new PlanePlacement(this.planes);
	}

	languagePlanes(): Plane[] {
		return this.planes.filter((p) => p.kind === "language");
	}

	/** Language planes whose letters are Latin script (choosable for a-z). */
	latinLanguages(): Plane[] {
		return this.languagePlanes().filter(
			(p) => !SCRIPT_LANGUAGE_CODES.has(p.code),
		);
	}

	/**
	 * Resolver that puts Latin-script letters on `latinLanguage`. `context` is
	 * the surrounding text, which decides Han (Chinese or Japanese) and
	 * Arabic script (Arabic or Urdu).
	 */
	resolver(latinLanguage: string, context = ""): ScriptPlaneResolver {
		return new ScriptPlaneResolver(
			this.planes,
			latinLanguage,
			scriptContextFor(context),
		);
	}

	/** Planes the text is written on, in order of first use, with character counts. */
	planesUsed(
		text: string,
		latinLanguage: string,
		context: string = text,
	): { plane: Plane; characters: number }[] {
		if (typeof text !== "string") {
			throw new ValidationError("text must be a string");
		}
		const resolver = this.resolver(latinLanguage, context);
		const counts = new Map<Plane, number>();
		for (const char of text) {
			if (char === "\n" || char === "\r") continue;
			const plane = resolver.planeFor(char.codePointAt(0) ?? -1);
			counts.set(plane, (counts.get(plane) ?? 0) + 1);
		}
		return [...counts].map(([plane, characters]) => ({ plane, characters }));
	}

	trace(text: string, latinLanguage: string): CharTrace[] {
		if (typeof text !== "string") {
			throw new ValidationError("text must be a string");
		}
		const resolver = this.resolver(latinLanguage, text);
		const traces: CharTrace[] = [];
		for (const char of text) {
			if (traces.length >= MAX_TRACE) break;
			if (char === "\n" || char === "\r") continue;
			const codePoint = char.codePointAt(0) ?? -1;
			const plane = resolver.planeFor(codePoint);
			const embedding = this.service.embedCharacter(plane, codePoint);
			const scale = Math.sqrt(STROKE_COUNT);
			const strokes = [...embedding.strokes].map((stroke, i) => ({
				stroke: stroke as Stroke,
				point: vec3(embedding.embedding, i * 3, scale),
			}));
			traces.push({
				char,
				codePoint,
				plane,
				planeIndex: this.planes.indexOf(plane),
				strokes,
				mean: meanOf(strokes.map((s) => s.point)),
				place: this.placement.pointFor(plane, codePoint),
				cell: this.lattice.toCell(codePoint),
			});
		}
		return traces;
	}
}

function vec3(values: readonly number[], at: number, scale: number): Vector3 {
	return [
		(values[at] ?? 0) * scale,
		(values[at + 1] ?? 0) * scale,
		(values[at + 2] ?? 0) * scale,
	];
}

function meanOf(points: readonly Vector3[]): Vector3 {
	const n = points.length || 1;
	const sum = points.reduce<[number, number, number]>(
		(s, p) => [s[0] + p[0], s[1] + p[1], s[2] + p[2]],
		[0, 0, 0],
	);
	return [sum[0] / n, sum[1] / n, sum[2] / n];
}

export interface Camera {
	/** Rotation around the vertical (shared) axis, radians. */
	yaw: number;
	/** Tilt toward the viewer, radians, clamped to [-pi/2, pi/2]. */
	pitch: number;
}

export interface Projected {
	x: number;
	y: number;
	/** 1 = nearest the viewer, -1 = far side of the sphere. */
	depth: number;
}

export const MAX_PITCH = Math.PI / 2;

export function clampPitch(pitch: number): number {
	if (!Number.isFinite(pitch)) return 0;
	return Math.max(-MAX_PITCH, Math.min(MAX_PITCH, pitch));
}

/** Orthographic projection of a world point (z up) to screen pixels. */
export function project(
	v: Vector3,
	camera: Camera,
	radius: number,
	cx: number,
	cy: number,
): Projected {
	const [x, y, z] = v;
	const cyaw = Math.cos(camera.yaw);
	const syaw = Math.sin(camera.yaw);
	const x1 = x * cyaw - y * syaw;
	const y1 = x * syaw + y * cyaw;
	const cp = Math.cos(camera.pitch);
	const sp = Math.sin(camera.pitch);
	const y2 = y1 * cp - z * sp;
	const z2 = y1 * sp + z * cp;
	return { x: cx + x1 * radius, y: cy - z2 * radius, depth: -y2 };
}

/** Points around a plane's great circle, first point repeated at the end. */
export function greatCircle(
	planeAngle: number,
	segments = 96,
	geometry = new SphereGeometry(),
): Vector3[] {
	if (!Number.isInteger(segments) || segments < 3 || segments > 2_000) {
		throw new ValidationError("segments must be an integer in [3, 2000]");
	}
	return Array.from({ length: segments + 1 }, (_, i) =>
		geometry.pointOnPlane(planeAngle, (2 * Math.PI * i) / segments),
	);
}
