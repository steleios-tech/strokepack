import { ValidationError } from "../domain/validation.ts";
import { MinHeap } from "./MinHeap.ts";
import type { WordGraph } from "./WordGraph.ts";

export const DEFAULT_MAX_EXPANSIONS = 200_000;
export const MAX_EXPANSIONS = 2_000_000;
export const MAX_NEIGHBORS = 1_000;

export interface PathStep {
	readonly from: string;
	readonly to: string;
	readonly angle: number;
}

export interface PathResult {
	readonly path: readonly string[];
	readonly steps: readonly PathStep[];
	/** Sum of edge angles (radians): the length of the path on the sphere. */
	readonly totalAngle: number;
	/** Straight great-circle angle from start to goal: a lower bound. */
	readonly directAngle: number;
	readonly expanded: number;
}

export interface Neighbor {
	readonly word: string;
	readonly angle: number;
}

/**
 * Shortest word ladder by A*. The heuristic is the direct angle to the goal;
 * the angle is a metric on the sphere, so it never overestimates and obeys
 * the triangle inequality (consistent), which makes the first path found the
 * shortest one.
 */
export class PathFinder {
	constructor(private readonly graph: WordGraph) {}

	nearest(word: string, limit: number): Neighbor[] {
		if (!Number.isInteger(limit) || limit < 1 || limit > MAX_NEIGHBORS) {
			throw new ValidationError(
				`limit must be an integer in 1-${MAX_NEIGHBORS}`,
			);
		}
		return this.graph
			.neighbors(word)
			.map((w) => ({ word: w, angle: this.graph.angle(word, w) }))
			.sort((a, b) => a.angle - b.angle || (a.word < b.word ? -1 : 1))
			.slice(0, limit);
	}

	find(
		from: string,
		to: string,
		maxExpansions = DEFAULT_MAX_EXPANSIONS,
	): PathResult {
		if (
			!Number.isInteger(maxExpansions) ||
			maxExpansions < 1 ||
			maxExpansions > MAX_EXPANSIONS
		) {
			throw new ValidationError(
				`maxExpansions must be an integer in 1-${MAX_EXPANSIONS}`,
			);
		}
		this.graph.assertKnown(from);
		this.graph.assertKnown(to);
		const directAngle = this.graph.angle(from, to);

		const cost = new Map<string, number>([[from, 0]]);
		const cameFrom = new Map<string, string>();
		const closed = new Set<string>();
		const open = new MinHeap<string>();
		open.push(from, directAngle);
		let expanded = 0;

		for (let node = open.pop(); node !== undefined; node = open.pop()) {
			if (closed.has(node)) continue;
			if (node === to) {
				return this.result(from, to, cameFrom, directAngle, expanded);
			}
			closed.add(node);
			if (++expanded > maxExpansions) {
				throw new ValidationError(
					`no path found within ${maxExpansions} expansions`,
				);
			}
			const base = cost.get(node) ?? Number.POSITIVE_INFINITY;
			for (const next of this.graph.neighbors(node)) {
				if (closed.has(next)) continue;
				const tentative = base + this.graph.angle(node, next);
				if (tentative < (cost.get(next) ?? Number.POSITIVE_INFINITY)) {
					cost.set(next, tentative);
					cameFrom.set(next, node);
					open.push(next, tentative + this.graph.angle(next, to));
				}
			}
		}
		throw new ValidationError(
			`no path: ${JSON.stringify(to)} is not reachable from ${JSON.stringify(from)} by one-character edits`,
		);
	}

	private result(
		from: string,
		to: string,
		cameFrom: ReadonlyMap<string, string>,
		directAngle: number,
		expanded: number,
	): PathResult {
		const path = [to];
		for (let w = to; w !== from; ) {
			const prev = cameFrom.get(w);
			if (prev === undefined) throw new Error("broken path");
			path.unshift(prev);
			w = prev;
		}
		const steps = path.slice(1).map((w, i) => {
			const prev = path[i] ?? from;
			return { from: prev, to: w, angle: this.graph.angle(prev, w) };
		});
		const totalAngle = steps.reduce((sum, s) => sum + s.angle, 0);
		return { path, steps, totalAngle, directAngle, expanded };
	}
}
