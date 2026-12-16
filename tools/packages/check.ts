import { cp, mkdir, mkdtemp, readdir, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

/**
 * Makes every package as it would be uploaded, installs each in an empty
 * folder as a user would, and checks that they all give the same answers and
 * open each other's files. It uploads nothing.
 *
 *   bun run tools/packages/check.ts [folder for the finished packages]
 *
 * Needs cargo, Node.js with npm, and Python 3.11 or newer. CARGO_TOOLCHAIN
 * ("+name") and PYTHON choose other ones.
 */
const root = join(import.meta.dir, "../..");
const windows = process.platform === "win32";
const exe = windows ? ".exe" : "";
const toolchain = process.env.CARGO_TOOLCHAIN;
const cargo = ["cargo", ...(toolchain ? [toolchain] : [])];
const npm = windows ? ["cmd", "/c", "npm"] : ["npm"];
const python = process.env.PYTHON ?? (windows ? "python" : "python3");
const work = await mkdtemp(join(tmpdir(), "strokepack-packages-"));
const keep = process.argv[2];

const step = (text: string) => process.stdout.write(`[packages] ${text}\n`);

function run(command: string[], cwd = work): string {
	const ran = Bun.spawnSync(command, {
		cwd,
		env: {
			...process.env,
			INDEX_KEY_FILE: join(work, "index.key"),
			npm_config_update_notifier: "false",
		},
		stdout: "pipe",
		stderr: "pipe",
	});
	if (ran.exitCode !== 0) {
		throw new Error(
			`${command.join(" ")} failed:\n${ran.stdout}\n${ran.stderr}`,
		);
	}
	return ran.stdout.toString().replaceAll("\r\n", "\n");
}

function same(what: string, got: string, want: string): void {
	if (got !== want) {
		throw new Error(`${what}\ngot:\n${got}\nwanted:\n${want}`);
	}
}

const made = join(work, "made");
await mkdir(made);

/** Packs a crate, builds it from the packed file alone and installs it. */
async function installCrate(folder: string, binary: string): Promise<string> {
	const manifest = join(root, folder, "Cargo.toml");
	const target = join(work, "target");
	const { name, version } = (
		Bun.TOML.parse(await Bun.file(manifest).text()) as {
			package: { name: string; version: string };
		}
	).package;
	step(`${name} ${version} for crates.io`);
	run([
		...[...cargo, "package", "--locked", "--allow-dirty", "--no-verify"],
		...["--manifest-path", manifest, "--target-dir", target],
	]);
	const packed = `${name}-${version}`;
	await cp(
		join(target, "package", `${packed}.crate`),
		join(made, `${packed}.crate`),
	);
	run(["tar", "xzf", `${packed}.crate`], made);
	await cp(join(made, packed), join(work, packed), { recursive: true });
	await rm(join(made, packed), { recursive: true });
	const place = join(work, `installed-${name}`);
	run([
		...[...cargo, "install", "--locked", "--path", join(work, packed)],
		...["--root", place, "--target-dir", target],
	]);
	return join(place, "bin", `${binary}${exe}`);
}

async function installNpm(): Promise<string[]> {
	step("strokepack-sfi for npm");
	const folder = join(root, "tools/sfi-v3/typescript");
	run([process.execPath, "run", join(folder, "build.ts")], root);
	run([...npm, "pack", "--pack-destination", made], folder);
	const [file] = (await readdir(made)).filter((name) => name.endsWith(".tgz"));
	const project = join(work, "npm-project");
	await mkdir(project);
	await Bun.write(join(project, "package.json"), '{"type":"module"}');
	run(
		[
			...[...npm, "install", "--ignore-scripts", "--no-audit", "--no-fund"],
			join(made, file as string),
		],
		project,
	);
	await Bun.write(
		join(project, "use.ts"),
		`import { readFileSync } from "node:fs";
import { openIndex, parseKeyFile, type TypedMatch } from "strokepack-sfi";
const key = parseKeyFile(readFileSync(process.argv[2] as string));
const index = openIndex(readFileSync(process.argv[3] as string), key);
const found: TypedMatch[] = index.searchTyped("recieve", "en", 1);
console.log(JSON.stringify(found));
`,
	);
	// Types only, so that the check needs no type definitions for Node.js.
	await Bun.write(
		join(project, "types.ts"),
		`import { info, sealIndex, WordIndex, type TypedMatch } from "strokepack-sfi";
export const index: WordIndex = WordIndex.build([["chat", "fr"]]);
export const found: TypedMatch[] = index.searchTyped("chta", "fr", 1);
export const words: number = info(sealIndex(index, new Uint8Array(32), "sha512")).words;
// @ts-expect-error: no such suite
sealIndex(index, new Uint8Array(32), "md5");
`,
	);
	return ["node", join(project, "node_modules/strokepack-sfi/dist/sfi.js")];
}

async function installPython(): Promise<{ sfi: string[]; python: string }> {
	step("strokepack-sfi for PyPI");
	const folder = join(work, "python-source");
	await cp(join(root, "tools/sfi-v3/python"), folder, { recursive: true });
	const bin = windows ? "Scripts" : "bin";
	const venv = async (name: string) => {
		run([python, "-m", "venv", join(work, name)]);
		return join(work, name, bin, `python${exe}`);
	};
	const hashed = ["-m", "pip", "install", "-q", "--require-hashes"];
	const builder = await venv("build-env");
	run([
		...[builder, ...hashed, "--only-binary", ":all:"],
		...["-r", join(folder, "requirements-build.txt")],
	]);
	run([builder, "-m", "build", "--no-isolation", "--outdir", made, folder]);
	const user = await venv("user-env");
	run([
		...[user, ...hashed, "--only-binary", ":all:"],
		...["-r", join(folder, "requirements.txt")],
	]);
	const [wheel] = (await readdir(made)).filter((n) => n.endsWith(".whl"));
	run([user, "-m", "pip", "install", "-q", join(made, wheel as string)]);
	run([user, "-m", "pip", "check"]);
	return { sfi: [join(work, "user-env", bin, `sfi${exe}`)], python: user };
}

try {
	await Bun.write(join(work, "index.key"), `${"ab".repeat(32)}\n`);
	await Bun.write(
		join(work, "words.txt"),
		"receive\nreceipt\nrecipe\ncafé\tfr\nशांति\thi\nмир\tru\n和平\tzh\n🚀\n",
	);
	const node = await installNpm();
	const py = await installPython();
	const commands: [string, string[]][] = [
		["npm", node],
		["PyPI", py.sfi],
		["crates.io", [await installCrate("tools/sfi-v3/rust", "sfi")]],
	];

	step("every package opens every package's files");
	for (const flags of [[], ["--sha512"]]) {
		let first: string | undefined;
		for (const [maker, make] of commands) {
			const file = join(work, `${maker}${flags.length}.sfi`);
			run([...make, "build", file, "words.txt", "en", ...flags]);
			for (const [reader, read] of commands) {
				const what = `${reader} reading ${maker}'s file`;
				same(
					what,
					run([...read, "typed", file, "recieve", "en", "2"]),
					"1\treceive\ten\n2\trecipe\ten\n",
				);
				const all = ["cafe", "शाति", "мир", "和", "🚀"].map((word) =>
					run([...read, "search", file, word, "en", "8"]),
				);
				first ??= all.join("--\n");
				same(what, all.join("--\n"), first);
			}
		}
	}

	step("the libraries can be imported");
	const file = join(work, "npm0.sfi");
	const project = join(work, "npm-project");
	same(
		"import in Node.js",
		run(["node", "use.ts", join(work, "index.key"), file], project),
		'[{"word":"receive","language":"en","mistakes":1}]\n',
	);
	run(
		[
			...[process.execPath, join(root, "node_modules/typescript/bin/tsc")],
			...["--noEmit", "--strict", "--module", "nodenext"],
			...["--target", "esnext", "types.ts"],
		],
		project,
	);
	same(
		"import in Python",
		run([
			...[py.python, "-c"],
			"import sfi,sys; k=sfi.parse_key_file(open(sys.argv[1],'rb').read()); " +
				"print(sfi.open_index(open(sys.argv[2],'rb').read(), k).search_typed('recieve','en',1)[0].word)",
			...[join(work, "index.key"), file],
		]),
		"receive\n",
	);

	if (await Bun.file(join(root, "tools/strokepack/Cargo.toml")).exists()) {
		const strokepack = await installCrate("tools/strokepack", "strokepack");
		const key = join(work, "pack.key");
		run([strokepack, "keygen", key]);
		const env = process.env;
		env.STROKEPACK_KEY_FILE = key;
		run([strokepack, "pack", "words.txt", "words.spk", "--encrypt"]);
		run([strokepack, "unpack", "words.spk", "again.txt"]);
		same(
			"strokepack pack and unpack",
			await Bun.file(join(work, "again.txt")).text(),
			await Bun.file(join(work, "words.txt")).text(),
		);
	}
	if (keep) await cp(made, keep, { recursive: true });
	step(`all good: ${(await readdir(made)).join(", ")}`);
} finally {
	await rm(work, { recursive: true, force: true, maxRetries: 5 });
}
