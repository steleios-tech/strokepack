/**
 * Fixed-window rate limiter kept in memory. The service runs as one process,
 * so this is enough; several instances would need a shared store (Redis).
 * The map is pruned as it is used, and capped, so a flood of new keys cannot
 * exhaust memory: when full, new keys are refused (fail closed).
 */
export class RateLimiter {
	private readonly windows = new Map<
		string,
		{ start: number; count: number }
	>();

	constructor(
		readonly limit: number,
		readonly windowMs: number,
		private readonly maxKeys = 100_000,
		private readonly now: () => number = Date.now,
	) {
		if (!Number.isInteger(limit) || limit < 1)
			throw new Error("limit must be a positive integer");
		if (!Number.isInteger(windowMs) || windowMs < 1)
			throw new Error("windowMs must be a positive integer");
	}

	/** True when the call is allowed, and counts it. */
	allow(key: string): boolean {
		const t = this.now();
		const w = this.windows.get(key);
		if (w && t - w.start < this.windowMs) {
			if (w.count >= this.limit) return false;
			w.count++;
			return true;
		}
		if (!w && this.windows.size >= this.maxKeys) {
			this.prune(t);
			if (this.windows.size >= this.maxKeys) return false;
		}
		this.windows.set(key, { start: t, count: 1 });
		return true;
	}

	private prune(t: number): void {
		for (const [k, w] of this.windows)
			if (t - w.start >= this.windowMs) this.windows.delete(k);
	}
}
