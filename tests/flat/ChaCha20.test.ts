import { describe, expect, test } from "bun:test";
import { createCipheriv } from "node:crypto";
import { CHACHA_BLOCK, ChaCha20 } from "../../src/services/flat/ChaCha20.ts";
import {
	DEFAULT_SUITE,
	SUITE_NAMES,
	suiteById,
	suiteByName,
} from "../../src/services/flat/CipherSuites.ts";

const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const bytes = (h: string) => Uint8Array.from(Buffer.from(h, "hex"));
const KEY_0_31 = Uint8Array.from({ length: 32 }, (_, i) => i);

describe("ChaCha20 (RFC 8439)", () => {
	test("section 2.3.2 block function test vector", () => {
		const c = new ChaCha20(KEY_0_31, bytes("000000090000004a00000000"), 1);
		expect(hex(c.next(64))).toBe(
			"10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4ed2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e",
		);
	});

	test("section 2.4.2 encryption test vector (sunscreen)", () => {
		const plain = new TextEncoder().encode(
			"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.",
		);
		const ks = new ChaCha20(
			KEY_0_31,
			bytes("000000000000004a00000000"),
			1,
		).next(plain.length);
		const ct = plain.map((p, i) => p ^ (ks[i] as number));
		expect(hex(ct)).toBe(
			"6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0bf91b65c5524733ab8f593dabcd62b3571639d624e65152ab8f530c359f0861d807ca0dbf500d6a6156a38e088a22b65e52bc514d16ccf806818ce91ab77937365af90bbf74a35be6b40b8eedf2785e42874d",
		);
	});

	// Reference from Python `cryptography` (OpenSSL), counter 0, 200 bytes:
	// crosses three block boundaries.
	const REF =
		"72c605ecb31cd94ebc0a7d52b35a2dcce0015d1a39d015ad3c018ded7af17be7ec287d37abca27b9b5d2cb7180a4360447528f1c823151185da21d93de143f482c75f1236c9baf2c177601cabf1a7b75e1d6e4f1e73ad07f0ed6b0f441602bee2ce001749d10d7c02989058641fe70bad0e5ec20311a4fb6d31624ccddf331fbd16780d19d105df28658b0e16c83c31056d6bbce6fd5f846c0e37130cea871ee466dd866e8f1c7022d4622bb253a2a7968ad0d37399d777b364c88188e7228bb204a3ef8cb11442d";
	const key7 = new Uint8Array(32).fill(7);
	const nonce = bytes("000102030405060708090a0b");

	test("matches OpenSSL across block boundaries", () => {
		expect(hex(new ChaCha20(key7, nonce).next(200))).toBe(REF);
	});

	test("the stream is the same however it is read", () => {
		for (const sizes of [
			[1, 63, 1, 135],
			[64, 64, 72],
			[0, 7, 0, 193],
			[200],
		]) {
			const c = new ChaCha20(key7, nonce);
			expect(sizes.map((n) => hex(c.next(n))).join("")).toBe(REF);
		}
	});

	test("works on key and nonce views inside larger buffers", () => {
		const buf = new Uint8Array(64);
		buf.fill(7, 5, 37);
		buf.set(nonce, 40);
		const c = new ChaCha20(buf.subarray(5, 37), buf.subarray(40, 52));
		expect(hex(c.next(200))).toBe(REF);
	});

	test("rejects bad key, nonce and counter", () => {
		expect(() => new ChaCha20(new Uint8Array(31), nonce)).toThrow("32 bytes");
		expect(() => new ChaCha20(new Uint8Array(33), nonce)).toThrow("32 bytes");
		expect(() => new ChaCha20(key7, new Uint8Array(8))).toThrow("12 bytes");
		expect(() => new ChaCha20(key7, new Uint8Array(16))).toThrow("12 bytes");
		for (const bad of [-1, 2 ** 32, 1.5, Number.NaN]) {
			expect(() => new ChaCha20(key7, nonce, bad)).toThrow("32 bits");
		}
		expect(() => new ChaCha20(key7, nonce, 0xffffffff)).not.toThrow();
	});

	test("fails closed when the 32-bit block counter runs out", () => {
		const c = new ChaCha20(key7, nonce, 0xffffffff);
		expect(c.next(CHACHA_BLOCK).length).toBe(CHACHA_BLOCK); // last block
		expect(() => c.next(1)).toThrow("exhausted"); // never wraps to block 0
	});
});

describe("cipher suites", () => {
	test("registry: names, ids and the CNSA 2.0 default", () => {
		expect(SUITE_NAMES).toEqual([
			"aes-256-ctr",
			"chacha20",
			"aes-256-ctr-sha384",
			"aes-256-ctr-sha512",
		]);
		expect(DEFAULT_SUITE).toBe("aes-256-ctr-sha384");
		expect(suiteByName("aes-256-ctr").id).toBe(1);
		expect(suiteByName("chacha20").id).toBe(2);
		expect(suiteById(1).name).toBe("aes-256-ctr");
		expect(suiteById(2).name).toBe("chacha20");
		expect(suiteById(3).name).toBe("aes-256-ctr-sha384");
		expect(suiteById(4).name).toBe("aes-256-ctr-sha512");
	});

	test("unknown names and ids are refused", () => {
		for (const bad of ["", "aes", "AES-256-CTR", "chacha20 ", "rc4"]) {
			expect(() => suiteByName(bad)).toThrow("cipher must be one of");
		}
		for (const bad of [0, 5, 255, -1, 1.5]) {
			expect(() => suiteById(bad)).toThrow("unknown cipher suite");
		}
	});

	test("aes-256-ctr: counter = nonce || 32-bit block counter from 0", () => {
		// Same as NIST SP 800-38A CTR with that initial counter block.
		const key = new Uint8Array(32).fill(7);
		const nonce = bytes("000102030405060708090a0b");
		const iv = Buffer.concat([Buffer.from(nonce), Buffer.alloc(4)]);
		const ref = createCipheriv("aes-256-ctr", key, iv).update(
			Buffer.alloc(100),
		);
		const s = suiteByName("aes-256-ctr").open(key, nonce);
		expect(hex(Uint8Array.from([...s.next(37), ...s.next(63)]))).toBe(hex(ref));
	});

	test("the two suites give unrelated streams for the same key and nonce", () => {
		const key = new Uint8Array(32).fill(7);
		const nonce = bytes("000102030405060708090a0b");
		const a = suiteByName("aes-256-ctr").open(key, nonce).next(64);
		const c = suiteByName("chacha20").open(key, nonce).next(64);
		expect(hex(a)).not.toBe(hex(c));
	});
});
