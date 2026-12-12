import { describe, expect, test } from "bun:test";
import { ValidationError } from "../src/domain/validation.ts";
import { ByteStrokeCodec } from "../src/services/ByteStrokeCodec.ts";
import {
	DECRYPT_FAILED,
	DEFAULT_ITERATIONS,
	HASHES,
	type HashName,
	MAX_ITERATIONS,
	MAX_PLAINTEXT_BYTES,
	MIN_PASSPHRASE_LENGTH,
	StrokeCipher,
} from "../src/services/StrokeCipher.ts";

// Low iterations keep tests fast; production default is checked separately.
const FAST = { iterations: 1_000, minIterations: 1_000 };
const cipher = new StrokeCipher(FAST);
const codec = new ByteStrokeCodec();
const PASS = "correct horse battery";
const HEADER = 33;

/** Flip one bit of byte `index` in an encrypted message. */
function tamper(script: string, index: number): string {
	const bytes = codec.decode(script);
	bytes[index] = (bytes[index] ?? 0) ^ 1;
	return codec.encode(bytes);
}

describe("StrokeCipher round trip", () => {
	test("decrypts what it encrypted, in any script", async () => {
		const text = "मेरा नाम Asha है\nI ❤️ 🍕 🇮🇳";
		const script = await cipher.encrypt(text, PASS);
		expect(await cipher.decrypt(script, PASS)).toBe(text);
	});

	test("output is only strokes and spaces", async () => {
		const script = await cipher.encrypt("dog", PASS);
		expect(script).toMatch(/^[\\|/ ]+$/);
		// header 33 + 3 bytes + 16-byte tag
		expect(codec.decode(script)).toHaveLength(HEADER + 3 + 16);
	});

	test("same text and passphrase give different strokes each time", async () => {
		const a = await cipher.encrypt("dog", PASS);
		const b = await cipher.encrypt("dog", PASS);
		expect(a).not.toBe(b);
	});

	test("repeated letters do not repeat in the output", async () => {
		const bytes = codec.decode(await cipher.encrypt("eeeeeeee", PASS));
		const body = bytes.slice(HEADER, HEADER + 8);
		expect(new Set(body).size).toBeGreaterThan(1);
	});

	test("NFC and NFD forms of a passphrase derive the same key", async () => {
		const nfc = "café passphrase".normalize("NFC");
		const nfd = nfc.normalize("NFD");
		const script = await cipher.encrypt("secret", nfc);
		expect(await cipher.decrypt(script, nfd)).toBe("secret");
	});

	test("decrypts after the strokes are re-wrapped", async () => {
		const script = await cipher.encrypt("dog", PASS);
		const wrapped = script.replaceAll(" ", "").replace(/(.{40})/g, "$1\n");
		expect(await cipher.decrypt(wrapped, PASS)).toBe("dog");
	});

	test("decrypts with a higher iteration count than the minimum", async () => {
		const slow = new StrokeCipher({ iterations: 2_000, minIterations: 1_000 });
		expect(await cipher.decrypt(await slow.encrypt("x", PASS), PASS)).toBe("x");
	});
});

describe("StrokeCipher tamper and wrong key", () => {
	test("wrong passphrase fails with the generic message", async () => {
		const script = await cipher.encrypt("dog", PASS);
		await expect(cipher.decrypt(script, "wrong horse battery")).rejects.toThrow(
			DECRYPT_FAILED,
		);
	});

	test("flipping a bit anywhere in salt, iv, body or tag fails", async () => {
		const script = await cipher.encrypt("dog", PASS);
		const total = codec.decode(script).length;
		for (const index of [5, 20, 21, 32, HEADER, HEADER + 2, total - 1]) {
			await expect(cipher.decrypt(tamper(script, index), PASS)).rejects.toThrow(
				DECRYPT_FAILED,
			);
		}
	});

	test("truncated messages are rejected", async () => {
		const script = await cipher.encrypt("dog", PASS);
		const bytes = codec.decode(script);
		const short = codec.encode(bytes.slice(0, HEADER + 15));
		await expect(cipher.decrypt(short, PASS)).rejects.toThrow(/too short/);
		const cut = codec.encode(bytes.slice(0, -1));
		await expect(cipher.decrypt(cut, PASS)).rejects.toThrow(DECRYPT_FAILED);
	});

	test("unknown version is rejected", async () => {
		const bytes = codec.decode(await cipher.encrypt("dog", PASS));
		for (const v of [0, 4, 255]) {
			bytes[0] = v;
			await expect(cipher.decrypt(codec.encode(bytes), PASS)).rejects.toThrow(
				/version/,
			);
		}
	});

	test("iteration count below the minimum or above the max is rejected", async () => {
		const bytes = codec.decode(await cipher.encrypt("dog", PASS));
		const view = new DataView(bytes.buffer);
		view.setUint32(1, 999);
		await expect(cipher.decrypt(codec.encode(bytes), PASS)).rejects.toThrow(
			/unsafe iteration/,
		);
		view.setUint32(1, MAX_ITERATIONS + 1);
		await expect(cipher.decrypt(codec.encode(bytes), PASS)).rejects.toThrow(
			/unsafe iteration/,
		);
	});

	test("default cipher refuses low-iteration messages", async () => {
		const weak = await cipher.encrypt("dog", PASS);
		await expect(new StrokeCipher().decrypt(weak, PASS)).rejects.toThrow(
			/unsafe iteration/,
		);
	});
});

describe("StrokeCipher validation", () => {
	test("passphrase length boundaries", async () => {
		const ok = "a".repeat(MIN_PASSPHRASE_LENGTH);
		expect(await cipher.encrypt("x", ok)).toBeString();
		await expect(cipher.encrypt("x", ok.slice(1))).rejects.toThrow(
			/passphrase/,
		);
		await expect(cipher.encrypt("x", "a".repeat(1_025))).rejects.toThrow(
			/passphrase/,
		);
		await expect(cipher.encrypt("x", " ".repeat(20))).rejects.toThrow(
			/whitespace/,
		);
	});

	test("passphrase length counts characters, not UTF-16 units", async () => {
		// 6 emoji = 12 UTF-16 units but only 6 characters.
		await expect(cipher.encrypt("x", "😀".repeat(6))).rejects.toThrow(
			/passphrase/,
		);
	});

	test("rejects non-string and malformed passphrases", async () => {
		await expect(cipher.encrypt("x", 1 as unknown as string)).rejects.toThrow(
			ValidationError,
		);
		await expect(cipher.encrypt("x", `${PASS}\uD800`)).rejects.toThrow(
			/well-formed/,
		);
		await expect(cipher.decrypt("|||", "short")).rejects.toThrow(/passphrase/);
	});

	test("rejects empty, malformed and oversize text", async () => {
		await expect(cipher.encrypt("", PASS)).rejects.toThrow(/non-empty/);
		await expect(cipher.encrypt("a\uDC00", PASS)).rejects.toThrow(/surrogate/);
		await expect(
			cipher.encrypt(null as unknown as string, PASS),
		).rejects.toThrow(ValidationError);
		// Within UTF-16 limit but over the byte limit once UTF-8 encoded.
		const hindi = "भ".repeat(Math.floor(MAX_PLAINTEXT_BYTES / 3) + 1);
		await expect(cipher.encrypt(hindi, PASS)).rejects.toThrow(/bytes/);
		await expect(
			cipher.encrypt("a".repeat(MAX_PLAINTEXT_BYTES), PASS),
		).resolves.toBeString();
	});

	test("rejects malformed stroke input before deriving a key", async () => {
		await expect(cipher.decrypt("", PASS)).rejects.toThrow(/empty/);
		await expect(cipher.decrypt("abcdef", PASS)).rejects.toThrow(/stroke 0/);
	});

	test("constructor rejects unsafe settings", () => {
		expect(
			() => new StrokeCipher({ iterations: 999, minIterations: 1_000 }),
		).toThrow(ValidationError);
		expect(
			() => new StrokeCipher({ iterations: 1.5, minIterations: 1 }),
		).toThrow(ValidationError);
		expect(() => new StrokeCipher({ iterations: MAX_ITERATIONS + 1 })).toThrow(
			ValidationError,
		);
		expect(() => new StrokeCipher({ minIterations: 0 })).toThrow(
			ValidationError,
		);
		expect(
			() => new StrokeCipher({ iterations: DEFAULT_ITERATIONS - 1 }),
		).toThrow(ValidationError);
	});

	test("a broken random source is caught", async () => {
		const bad = new StrokeCipher({ ...FAST, random: () => new Uint8Array(1) });
		await expect(bad.encrypt("x", PASS)).rejects.toThrow(/wrong length/);
	});
});

describe("StrokeCipher hash suites", () => {
	const withHash = (hash: HashName, minHash: HashName = "sha256") =>
		new StrokeCipher({ ...FAST, hash, minHash });

	test("every hash round trips and is named by the version byte", async () => {
		for (const [i, hash] of HASHES.entries()) {
			const c = withHash(hash);
			const script = await c.encrypt("नमस्ते firmware", PASS);
			expect(codec.decode(script)[0]).toBe(i + 1);
			// any reader whose minimum the message meets opens it
			expect(await cipher.decrypt(script, PASS)).toBe("नमस्ते firmware");
			expect(await withHash(hash, hash).decrypt(script, PASS)).toBe(
				"नमस्ते firmware",
			);
		}
	});

	test("the default stays version 1 (PBKDF2-HMAC-SHA256)", async () => {
		expect(codec.decode(await cipher.encrypt("x", PASS))[0]).toBe(1);
	});

	test("a minimum hash refuses weaker messages before deriving a key", async () => {
		for (const made of HASHES) {
			const script = await withHash(made).encrypt("x", PASS);
			for (const min of HASHES) {
				const reader = withHash(min, min);
				if (HASHES.indexOf(made) >= HASHES.indexOf(min)) {
					expect(await reader.decrypt(script, PASS)).toBe("x");
				} else {
					// a wrong passphrase still reports the hash: no key was derived
					await expect(
						reader.decrypt(script, "wrong passphrase here"),
					).rejects.toThrow(`message uses ${made}, but ${min} or stronger`);
				}
			}
		}
	});

	test("the version byte can't be changed to another hash", async () => {
		for (const made of HASHES) {
			const bytes = codec.decode(await withHash(made).encrypt("x", PASS));
			for (const to of [1, 2, 3].filter((v) => v !== bytes[0])) {
				const relabelled = Uint8Array.from(bytes);
				relabelled[0] = to;
				await expect(
					cipher.decrypt(codec.encode(relabelled), PASS),
				).rejects.toThrow(DECRYPT_FAILED);
			}
		}
	});

	test("PBKDF2-HMAC-SHA384 and -SHA512 keys match OpenSSL", async () => {
		// openssl kdf -keylen 32 -kdfopt digest:SHA384 (or SHA512)
		//   -kdfopt pass:"correct horse battery"
		//   -kdfopt hexsalt:000102030405060708090a0b0c0d0e0f -kdfopt iter:1000 PBKDF2
		const openssl: Record<string, string> = {
			sha384:
				"f9c607bf3457bb39bbe4887dd15ab79b0e2552d868f0379c1b2f1c796f24ad43",
			sha512:
				"4e8c45522e72ddfa6b6515bf57a0aea51dae20361fbb2e6b96c17d67813ae3c9",
		};
		const salt = Uint8Array.from({ length: 16 }, (_, i) => i);
		const iv = Uint8Array.from({ length: 12 }, (_, i) => 0x10 + i);
		for (const hash of ["sha384", "sha512"] as const) {
			const fixed = [salt, iv];
			const c = new StrokeCipher({
				...FAST,
				hash,
				random: () => Uint8Array.from(fixed.shift() ?? []),
			});
			const message = codec.decode(await c.encrypt("known answer", PASS));
			const key = await crypto.subtle.importKey(
				"raw",
				Buffer.from(openssl[hash] ?? "", "hex"),
				"AES-GCM",
				false,
				["decrypt"],
			);
			const plain = await crypto.subtle.decrypt(
				{ name: "AES-GCM", iv, additionalData: message.slice(0, HEADER) },
				key,
				message.slice(HEADER),
			);
			expect(new TextDecoder().decode(plain)).toBe("known answer");
		}
	});

	test("constructor rejects unknown hashes and a hash below the minimum", () => {
		for (const bad of ["sha1", "SHA384", "sha3-384", "", "md5"]) {
			expect(
				() => new StrokeCipher({ ...FAST, hash: bad as HashName }),
			).toThrow(ValidationError);
			expect(
				() => new StrokeCipher({ ...FAST, minHash: bad as HashName }),
			).toThrow(ValidationError);
		}
		expect(() => withHash("sha256", "sha384")).toThrow(/weaker than minHash/);
		expect(() => withHash("sha384", "sha512")).toThrow(/weaker than minHash/);
		expect(() => withHash("sha512", "sha384")).not.toThrow();
	});
});
