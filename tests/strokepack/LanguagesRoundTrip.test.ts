import { describe, expect, test } from "bun:test";
import {
	existsSync,
	mkdtempSync,
	readFileSync,
	rmSync,
	writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import languages from "../../config/languages.json";
import { MAIN_RANGES } from "../../src/services/PlanePlacement.ts";
import { StrokepackCli } from "../../src/strokepack/Strokepack.ts";

/**
 * Every language plane through the real strokepack binary: text in each of
 * the 46 languages (Aramaic included) must come back byte for byte, in text
 * and packed form, signed, and from a single Merkle manifest that covers all
 * of them (each device installs only its own language's pack).
 */
const repo = join(import.meta.dir, "..", "..");
const exe = StrokepackCli.defaultExe(repo);

/**
 * Letters for languages written in Latin script (no range of their own):
 * the ones their alphabets add, so non-ASCII UTF-8 is exercised too.
 */
const LATIN_LETTERS: Record<string, string> = {
	en: "The quick brown fox",
	es: "ñÑáéíóúüÜ¿¡",
	fr: "àâæçéèêëîïôœùûüÿ",
	de: "äöüÄÖÜß",
	pt: "ãõáâàçéêíóôú",
	tr: "çÇğĞıİöÖşŞüÜ",
	vi: "ăâđêôơưạảấầẩẫậắằẳẵặẹẻẽếềểễệỉịọỏốồổỗộớờởỡợụủứừửữựỳỵỷỹ",
	id: "Selamat pagi",
	it: "àèéìíîòóùú",
	sw: "Habari ya asubuhi",
	yo: "ẹọṣẸỌṢáàéèíìóòúùńǹ",
	ha: "ɓɗƙƴƁƊƘƳ",
	zu: "Sawubona",
	// "Other scripts": no language claims them; include astral characters.
	und: "ᚠᛇᚻ ᚛ᚑᚌᚐ᚜ 😀👋🏽 𝔘𝔫𝔦 ꓄ꓱꓢꓔ",
};

/** Languages whose alphabet needs nothing beyond ASCII. */
const ASCII_ONLY = new Set(["en", "id", "sw", "zu"]);

/** Sample text for one language: its letters, or its whole main range. */
function sample(code: string): string {
	const range = MAIN_RANGES[code];
	if (range === undefined) {
		return `${LATIN_LETTERS[code] ?? code} ${code}\n`;
	}
	const [lo, hi] = range;
	let out = "";
	for (let cp = lo; cp <= hi; cp++) {
		if (cp < 0xd800 || cp > 0xdfff) out += String.fromCodePoint(cp);
	}
	return `${out}\n`;
}

const codes = (languages as { code: string }[]).map((l) => l.code);

describe.skipIf(!existsSync(exe))(
	"every language plane through strokepack",
	() => {
		const dir = mkdtempSync(join(tmpdir(), "languages-"));
		const at = (n: string) => join(dir, n);
		const secret = { keyFile: at("app.key") };
		Bun.spawnSync([exe, "keygen", secret.keyFile]);
		Bun.spawnSync([exe, "sign-keygen", at("k.sign"), at("k.pub")]);
		const packer = new StrokepackCli(exe, secret);
		const signer = new StrokepackCli(exe, secret, { signKey: at("k.sign") });
		const reader = new StrokepackCli(exe, secret, { verifyKey: at("k.pub") });
		const inputs = new Map(codes.map((c) => [c, sample(c)]));
		for (const [code, text] of inputs) writeFileSync(at(`${code}.txt`), text);

		test("all 46 planes are covered (45 languages and other scripts)", () => {
			expect(codes.length).toBe(46);
			expect(codes).toContain("arc");
			expect(codes.at(-1)).toBe("und");
			for (const [code, text] of inputs) {
				if (!ASCII_ONLY.has(code)) {
					expect([...text].some((c) => (c.codePointAt(0) ?? 0) > 0x7f)).toBe(
						true,
					);
				}
			}
		});

		test("text and packed form round-trip byte for byte", () => {
			for (const code of codes) {
				for (const packed of [false, true]) {
					const out = at(`${code}-${packed}.spk`);
					packer.pack(at(`${code}.txt`), out, { release: 1, packed });
					const back = packer.unpackToBytes(out, 1 << 22);
					const want = readFileSync(at(`${code}.txt`));
					expect(Buffer.from(back.data).equals(want)).toBe(true);
					const text = inputs.get(code);
					if (text === undefined) throw new Error(`no sample for ${code}`);
					expect(
						new TextDecoder("utf-8", { fatal: true }).decode(back.data),
					).toBe(text);
				}
			}
			// 92 strokepack runs: allow for a cold first start on a busy machine.
		}, 60_000);

		test("signed packs verify in every language", () => {
			for (const code of codes) {
				const out = at(`${code}-signed.spk`);
				signer.pack(at(`${code}.txt`), out, { release: 2 });
				const back = reader.unpackToBytes(out, 1 << 22);
				expect(back.signature).toBe("verified");
				expect(
					Buffer.from(back.data).equals(readFileSync(at(`${code}.txt`))),
				).toBe(true);
			}
		}, 60_000);

		test("one Merkle manifest covers all languages; each device gets its own", () => {
			const entries = codes.map((code) => {
				const pack = at(`${code}-m.spk`);
				packer.pack(at(`${code}.txt`), pack, { release: 3, packed: true });
				return { name: `planes/${code}`, pack };
			});
			const proofs = at("proofs");
			const written = signer.manifest(proofs, entries, {
				manifestVersion: 1,
				expiresInSeconds: 3600,
				merkle: true,
			});
			expect(written.entries).toBe(46);
			for (const [i, code] of codes.entries()) {
				const r = reader.unpackWithManifest(entries[i]?.pack ?? "", 1 << 22, {
					manifest: join(proofs, "planes", `${code}.spp`),
					name: `planes/${code}`,
					state: at(`device-${code}.state`),
				});
				expect(r.name).toBe(`planes/${code}`);
				expect(
					Buffer.from(r.data).equals(readFileSync(at(`${code}.txt`))),
				).toBe(true);
			}
			// A device for one language can't install another's pack.
			expect(() =>
				reader.unpackWithManifest(entries[1]?.pack ?? "", 1 << 22, {
					manifest: join(proofs, "planes", `${codes[0]}.spp`),
					name: `planes/${codes[0]}`,
					state: at("device-cross.state"),
				}),
			).toThrow();
		}, 60_000);

		test("cleanup", () => {
			rmSync(dir, { recursive: true, force: true });
		});
	},
);
