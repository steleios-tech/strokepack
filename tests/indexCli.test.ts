import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { mkdtemp, open, readdir, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

const CLI = join(import.meta.dir, "../src/cli/index.ts");
const KEY = "ab".repeat(32);
let dir = "";
const at = (name: string) => join(dir, name);

beforeAll(async () => {
	dir = await mkdtemp(join(tmpdir(), "index-cli-"));
	await Bun.write(at("key"), `${KEY}\n`);
	await Bun.write(at("other-key"), "cd".repeat(32));
	await Bun.write(at("words.txt"), "chat\tfr\nchat\r\nchar\n\nशांति\n🚀\n");
});
afterAll(() => rm(dir, { recursive: true, force: true }));

async function run(args: string[], key: string | undefined = at("key")) {
	const process_ = Bun.spawn([process.execPath, CLI, ...args], {
		env: { ...process.env, INDEX_KEY_FILE: key, LOG_LEVEL: "info" },
		stdout: "pipe",
		stderr: "pipe",
	});
	const [out, err, code] = await Promise.all([
		new Response(process_.stdout).text(),
		new Response(process_.stderr).text(),
		process_.exited,
	]);
	return { out, err, code };
}

describe("index command", () => {
	test.each([
		[[], "aes-256-ctr-sha384"],
		[["--sha512"], "aes-256-ctr-sha512"],
	])("builds, describes and searches with %j", async (flags, suite) => {
		const file = at(`${suite}.sfi`);
		const built = await run(["build", file, at("words.txt"), ...flags]);
		expect(built.code).toBe(0);
		expect(built.out + built.err).not.toContain(KEY);

		const info = await run(["info", file], "");
		expect(JSON.parse(info.out)).toMatchObject({ suite, words: 5 });

		const found = await run(["search", file, "chat", "fr", "3"]);
		expect(found.out.trim().split("\n")).toEqual([
			"1.0000\tchat\tfr",
			"1.0000\tchat\ten",
			"0.9808\tchar\ten",
		]);
		const typed = await run(["typed", file, "chta", "fr", "3"]);
		expect(typed).toEqual({
			out: "1\tchat\tfr\n1\tchat\ten\n2\tchar\ten\n",
			err: "",
			code: 0,
		});
	});

	test("a failed build keeps the old file and leaves nothing behind", async () => {
		const file = at("keep.sfi");
		expect((await run(["build", file, at("words.txt")])).code).toBe(0);
		const before = await Bun.file(file).bytes();
		await Bun.write(at("bad.txt"), "fine\nnot fine\n");
		expect((await run(["build", file, at("bad.txt")])).code).toBe(1);
		expect(await Bun.file(file).bytes()).toEqual(before);
		const names = await readdir(dir);
		expect(names.filter((n) => n.includes(".tmp-"))).toEqual([]);
	});

	test("skips words that are too long and says so; names the line of a bad one", async () => {
		await Bun.write(at("long.txt"), `${"a".repeat(24)}\n${"a".repeat(25)}\n`);
		const file = at("long.sfi");
		const built = await run(["build", file, at("long.txt")]);
		expect(built.code).toBe(0);
		expect(JSON.parse(built.err)).toMatchObject({ level: "warn", skipped: 1 });
		expect(JSON.parse((await run(["info", file])).out).words).toBe(1);

		await Bun.write(at("line.txt"), "fine\n\nnot fine\n");
		const bad = await run(["build", at("line.sfi"), at("line.txt")]);
		expect(bad.code).toBe(1);
		expect(JSON.parse(bad.err).error).toStartWith("word list line 3:");
	});

	test("refuses a wrong, missing or malformed key", async () => {
		const file = at("locked.sfi");
		await run(["build", file, at("words.txt")]);
		const search = ["search", file, "chat"];
		const wrong = await run(search, at("other-key"));
		expect(wrong.code).toBe(1);
		expect(wrong.err).toContain("wrong key or damaged index file");
		expect(wrong.out).toBe("");
		for (const key of ["", at("absent"), at("words.txt")]) {
			expect((await run(search, key)).code).toBe(1);
		}
	});

	test.each([
		[[], 2],
		[["search", "x.sfi"], 2],
		[["typed", "x.sfi"], 2],
		[["typed", "x.sfi", "a", "en", "1", "more"], 2],
		[["build", "x.sfi"], 2],
		[["info", "absent.sfi"], 1],
		[["info", "words.txt"], 1],
	])("%j exits with %p", async (args, code) => {
		expect((await run(args)).code).toBe(code);
	});

	test("refuses a bad limit, a bad word list and a bad file name", async () => {
		const file = at("limits.sfi");
		await run(["build", file, at("words.txt")]);
		for (const limit of ["0", "x", "1001", "1.5"]) {
			expect((await run(["search", file, "a", "en", limit])).code).toBe(1);
			expect((await run(["typed", file, "a", "en", limit])).code).toBe(1);
		}
		await Bun.write(at("latin1.txt"), Uint8Array.from([0x63, 0xe9]));
		await Bun.write(at("tabs.txt"), "a\ten\tx\n");
		for (const list of ["latin1.txt", "tabs.txt", "absent.txt"]) {
			expect((await run(["build", at("n.sfi"), at(list)])).code).toBe(1);
		}
		expect((await run(["build", at("n.txt"), at("words.txt")])).code).toBe(1);
	});

	test("refuses a word list over 512 MiB without reading it", async () => {
		const list = await open(at("huge.txt"), "w");
		await list.truncate(512 * 1024 * 1024 + 1);
		await list.close();
		const built = await run(["build", at("huge.sfi"), at("huge.txt")]);
		await rm(at("huge.txt"));
		expect(built.code).toBe(1);
		expect(built.err).toContain("word list is too large");
	});
});
