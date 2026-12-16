/** Keeps the best k items under `cmp` (negative = better) with a heap. */
export class TopK<T> {
	/** The root is the worst kept item. */
	private readonly heap: T[] = [];

	constructor(
		private readonly k: number,
		private readonly cmp: (a: T, b: T) => number,
	) {}

	/** The worst kept item once k items are held, otherwise undefined. */
	get cutoff(): T | undefined {
		return this.heap.length === this.k ? this.heap[0] : undefined;
	}

	offer(item: T): void {
		const cutoff = this.cutoff;
		if (cutoff === undefined) {
			this.heap.push(item);
			this.up(this.heap.length - 1);
		} else if (this.cmp(item, cutoff) < 0) {
			this.heap[0] = item;
			this.down(0);
		}
	}

	sorted(): T[] {
		return [...this.heap].sort(this.cmp);
	}

	private worse(i: number, j: number): boolean {
		return this.cmp(this.heap[i] as T, this.heap[j] as T) > 0;
	}

	private swap(i: number, j: number): void {
		const t = this.heap[i] as T;
		this.heap[i] = this.heap[j] as T;
		this.heap[j] = t;
	}

	private up(from: number): void {
		let i = from;
		while (i > 0) {
			const parent = (i - 1) >> 1;
			if (!this.worse(i, parent)) return;
			this.swap(i, parent);
			i = parent;
		}
	}

	private down(from: number): void {
		let i = from;
		for (;;) {
			let w = i;
			for (const child of [2 * i + 1, 2 * i + 2]) {
				if (child < this.heap.length && this.worse(child, w)) w = child;
			}
			if (w === i) return;
			this.swap(i, w);
			i = w;
		}
	}
}
