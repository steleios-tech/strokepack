/** Binary min-heap keyed by a number (priority queue for A*). */
export class MinHeap<T> {
	private readonly items: { key: number; value: T }[] = [];

	get size(): number {
		return this.items.length;
	}

	push(value: T, key: number): void {
		if (!Number.isFinite(key)) {
			throw new RangeError("heap key must be finite");
		}
		this.items.push({ key, value });
		let i = this.items.length - 1;
		while (i > 0) {
			const parent = (i - 1) >> 1;
			if (this.keyAt(parent) <= this.keyAt(i)) break;
			this.swap(i, parent);
			i = parent;
		}
	}

	pop(): T | undefined {
		const top = this.items[0];
		const last = this.items.pop();
		if (top === undefined || last === undefined) return undefined;
		if (this.items.length > 0) {
			this.items[0] = last;
			let i = 0;
			for (;;) {
				const l = 2 * i + 1;
				const r = l + 1;
				let smallest = i;
				if (l < this.items.length && this.keyAt(l) < this.keyAt(smallest))
					smallest = l;
				if (r < this.items.length && this.keyAt(r) < this.keyAt(smallest))
					smallest = r;
				if (smallest === i) break;
				this.swap(i, smallest);
				i = smallest;
			}
		}
		return top.value;
	}

	private keyAt(i: number): number {
		return this.items[i]?.key ?? Number.POSITIVE_INFINITY;
	}

	private swap(i: number, j: number): void {
		const a = this.items[i];
		const b = this.items[j];
		if (a === undefined || b === undefined) return;
		this.items[i] = b;
		this.items[j] = a;
	}
}
