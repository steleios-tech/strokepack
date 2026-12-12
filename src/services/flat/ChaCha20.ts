import { ValidationError } from "../../domain/validation.ts";

/**
 * ChaCha20 keystream (RFC 8439, section 2.3: 256-bit key, 96-bit nonce,
 * 32-bit block counter). Bun's built-in crypto has no ChaCha20, so the
 * block function is written out here: additions, rotations and XORs on
 * 32-bit words only, with no tables or secret-dependent branches, so its
 * timing does not depend on the key. Checked against the RFC 8439 test
 * vectors and against Python's `cryptography` (tests/flat/ChaCha20.test.ts).
 */
const SIGMA = [0x61707865, 0x3320646e, 0x79622d32, 0x6b206574] as const;
export const CHACHA_BLOCK = 64;

const rotl = (v: number, n: number) => ((v << n) | (v >>> (32 - n))) >>> 0;

function quarter(x: Uint32Array, a: number, b: number, c: number, d: number) {
	x[a] = ((x[a] as number) + (x[b] as number)) >>> 0;
	x[d] = rotl((x[d] as number) ^ (x[a] as number), 16);
	x[c] = ((x[c] as number) + (x[d] as number)) >>> 0;
	x[b] = rotl((x[b] as number) ^ (x[c] as number), 12);
	x[a] = ((x[a] as number) + (x[b] as number)) >>> 0;
	x[d] = rotl((x[d] as number) ^ (x[a] as number), 8);
	x[c] = ((x[c] as number) + (x[d] as number)) >>> 0;
	x[b] = rotl((x[b] as number) ^ (x[c] as number), 7);
}

export class ChaCha20 {
	private readonly state = new Uint32Array(16);
	private readonly work = new Uint32Array(16);
	private readonly block = new Uint8Array(CHACHA_BLOCK);
	private readonly view = new DataView(this.block.buffer);
	private used = CHACHA_BLOCK;
	private exhausted = false;

	constructor(key: Uint8Array, nonce: Uint8Array, counter = 0) {
		if (key.length !== 32)
			throw new ValidationError("ChaCha20 key must be 32 bytes");
		if (nonce.length !== 12)
			throw new ValidationError("ChaCha20 nonce must be 12 bytes");
		if (!Number.isInteger(counter) || counter < 0 || counter > 0xffffffff) {
			throw new ValidationError("ChaCha20 counter must fit in 32 bits");
		}
		const k = new DataView(key.buffer, key.byteOffset, 32);
		const n = new DataView(nonce.buffer, nonce.byteOffset, 12);
		this.state.set(SIGMA, 0);
		for (let i = 0; i < 8; i++) this.state[4 + i] = k.getUint32(i * 4, true);
		this.state[12] = counter;
		for (let i = 0; i < 3; i++) this.state[13 + i] = n.getUint32(i * 4, true);
	}

	/** The next `count` keystream bytes. */
	next(count: number): Uint8Array {
		const out = new Uint8Array(count);
		let at = 0;
		while (at < count) {
			if (this.used === CHACHA_BLOCK) this.refill();
			const take = Math.min(CHACHA_BLOCK - this.used, count - at);
			out.set(this.block.subarray(this.used, this.used + take), at);
			this.used += take;
			at += take;
		}
		return out;
	}

	private refill(): void {
		if (this.exhausted) {
			throw new ValidationError(
				"ChaCha20 counter exhausted (256 GiB per nonce)",
			);
		}
		const x = this.work;
		x.set(this.state);
		for (let i = 0; i < 10; i++) {
			quarter(x, 0, 4, 8, 12);
			quarter(x, 1, 5, 9, 13);
			quarter(x, 2, 6, 10, 14);
			quarter(x, 3, 7, 11, 15);
			quarter(x, 0, 5, 10, 15);
			quarter(x, 1, 6, 11, 12);
			quarter(x, 2, 7, 8, 13);
			quarter(x, 3, 4, 9, 14);
		}
		for (let i = 0; i < 16; i++) {
			this.view.setUint32(
				i * 4,
				((x[i] as number) + (this.state[i] as number)) >>> 0,
				true,
			);
		}
		this.used = 0;
		if (this.state[12] === 0xffffffff) this.exhausted = true;
		else this.state[12] = (this.state[12] as number) + 1;
	}
}
