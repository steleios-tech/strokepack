import { ValidationError } from "../../domain/validation.ts";

/** 3^5 = 243 <= 256: five trits fit in one byte; values 243-255 never occur. */
export const TRITS_PER_BYTE = 5;
export const BYTE_STATES = 243;
const POW3 = [81, 27, 9, 3, 1] as const;

/** Byte (0-242) -> its 5 trits, most significant first. */
export const UNPACK: Uint8Array = (() => {
	const t = new Uint8Array(BYTE_STATES * TRITS_PER_BYTE);
	for (let b = 0; b < BYTE_STATES; b++) {
		let v = b;
		for (let i = TRITS_PER_BYTE - 1; i >= 0; i--) {
			t[b * TRITS_PER_BYTE + i] = v % 3;
			v = Math.floor(v / 3);
		}
	}
	return t;
})();

/** Packed size of `count` trits. */
export function packedBytes(count: number): number {
	return Math.ceil(count / TRITS_PER_BYTE);
}

/** Packs trits (each 0, 1 or 2) five to a byte; a last partial byte is padded with 0s. */
export function packTrits(trits: Uint8Array): Uint8Array {
	const out = new Uint8Array(packedBytes(trits.length));
	for (let i = 0; i < trits.length; i++) {
		const t = trits[i] as number;
		if (t > 2) throw new ValidationError(`trit ${i} is ${t}, not 0-2`);
		const at = Math.floor(i / TRITS_PER_BYTE);
		out[at] = (out[at] as number) + t * (POW3[i % TRITS_PER_BYTE] as number);
	}
	return out;
}

/**
 * Unpacks exactly `count` trits. Every byte must be below 243 and the
 * padding of a last partial byte must be 0, so each trit stream has exactly
 * one packed form (no hidden bits).
 */
export function unpackTrits(bytes: Uint8Array, count: number): Uint8Array {
	if (!Number.isSafeInteger(count) || count < 0) {
		throw new ValidationError("trit count must be a whole number");
	}
	if (bytes.length !== packedBytes(count)) {
		throw new ValidationError(
			`${count} trits need ${packedBytes(count)} bytes, got ${bytes.length}`,
		);
	}
	const out = new Uint8Array(count);
	for (let j = 0; j < bytes.length; j++) {
		const b = bytes[j] as number;
		if (b >= BYTE_STATES) {
			throw new ValidationError(`byte ${j} is ${b}: not a packed trit group`);
		}
		for (let k = 0; k < TRITS_PER_BYTE; k++) {
			const i = j * TRITS_PER_BYTE + k;
			const t = UNPACK[b * TRITS_PER_BYTE + k] as number;
			if (i < count) out[i] = t;
			else if (t !== 0) {
				throw new ValidationError("non-zero padding after the last trit");
			}
		}
	}
	return out;
}

/** Trits drawn as strokes: 0 = '\', 1 = '|', 2 = '/'. */
export function tritsToStrokes(trits: Uint8Array): string {
	let s = "";
	for (const t of trits) s += t === 0 ? "\\" : t === 1 ? "|" : "/";
	return s;
}

/** Growable trit buffer for writing a stream. */
export class TritWriter {
	private buf = new Uint8Array(1024);
	private n = 0;

	get length(): number {
		return this.n;
	}

	/** Writes `value` as exactly `width` trits, most significant first. */
	write(value: number, width: number): void {
		if (!Number.isSafeInteger(value) || value < 0 || value >= 3 ** width) {
			throw new ValidationError(`${value} does not fit in ${width} trits`);
		}
		this.ensure(width);
		for (let i = width - 1; i >= 0; i--) {
			this.buf[this.n + i] = value % 3;
			value = Math.floor(value / 3);
		}
		this.n += width;
	}

	toTrits(): Uint8Array {
		return this.buf.slice(0, this.n);
	}

	private ensure(extra: number): void {
		if (this.n + extra <= this.buf.length) return;
		let size = this.buf.length * 2;
		while (size < this.n + extra) size *= 2;
		const next = new Uint8Array(size);
		next.set(this.buf.subarray(0, this.n));
		this.buf = next;
	}
}

/** Reads a trit stream written by TritWriter; never reads past the end. */
export class TritReader {
	private at = 0;

	constructor(private readonly trits: Uint8Array) {}

	get remaining(): number {
		return this.trits.length - this.at;
	}

	read(width: number): number {
		if (width > this.remaining) {
			throw new ValidationError("trit stream ends early");
		}
		let v = 0;
		for (let i = 0; i < width; i++) {
			v = v * 3 + (this.trits[this.at + i] as number);
		}
		this.at += width;
		return v;
	}
}
