/**
 * Runs every test suite and quality gate on this machine and records the
 * result of each individual test, as JSON, for `render.ts`.
 *
 *   bun run tools/report/collect.ts            -> reports/results-<os>.json
 *
 * Nothing is summarised by hand: every count in the report comes from a
 * runner's own output, parsed here. The record holds tool versions and a
 * fingerprint of the sources (SHA-256 over every tested file), so runs on
 * different platforms can be shown to have tested the same code. It never
 * records a user name, host name or absolute path.
 */
import { createHash } from "node:crypto";
import {
	existsSync,
	mkdirSync,
	readdirSync,
	readFileSync,
	rmSync,
	statSync,
} from "node:fs";
import { arch, homedir, platform, release } from "node:os";
import { join, relative, sep } from "node:path";
import type { Gate, Platform, RunRecord, Suite, TestResult } from "./types.ts";

const ROOT = join(import.meta.dir, "..", "..");
const IS_WINDOWS = platform() === "win32";
const OS: Platform = IS_WINDOWS ? "windows" : "linux";
/**
 * Optional rustup toolchain for every cargo and rustc call, e.g.
 * REPORT_CARGO_TOOLCHAIN=1.99.1-x86_64-pc-windows-gnu on Windows without the
 * MSVC build tools. Unset: the crates' own rust-toolchain.toml applies.
 */
const TOOLCHAIN = process.env.REPORT_CARGO_TOOLCHAIN ?? "";
if (TOOLCHAIN !== "" && !/^[A-Za-z0-9._-]{1,64}$/.test(TOOLCHAIN)) {
	throw new Error("REPORT_CARGO_TOOLCHAIN must be a rustup toolchain name");
}
const CARGO = TOOLCHAIN === "" ? ["cargo"] : ["cargo", `+${TOOLCHAIN}`];
const RUSTC = TOOLCHAIN === "" ? ["rustc"] : ["rustc", `+${TOOLCHAIN}`];
const LINUX_PY = "/tmp/sfi-py/bin/python";
const LINUX_PY3 = "/tmp/sfi-py3/bin/python";

interface Ran {
	code: number;
	out: string;
	ms: number;
}

/** Runs a command; output is stdout and stderr together, paths scrubbed. */
function run(cmd: string[], cwd: string, timeoutMs = 900_000): Ran {
	const t = performance.now();
	const p = Bun.spawnSync(cmd, {
		cwd: join(ROOT, cwd),
		stdout: "pipe",
		stderr: "pipe",
		timeout: timeoutMs,
		env: {
			...process.env,
			CARGO_TERM_COLOR: "never",
			NO_COLOR: "1",
			FORCE_COLOR: "0",
		},
	});
	const raw = `${p.stdout.toString()}\n${p.stderr.toString()}`;
	return {
		code: p.exitCode ?? 1,
		out: scrub(raw),
		ms: Math.round(performance.now() - t),
	};
}

/** Removes absolute paths and colour codes from captured output. */
function scrub(s: string): string {
	const home = homedir();
	return s
		.replace(/\r\n?/g, "\n")
		.replace(new RegExp(`${String.fromCharCode(27)}\\[[0-9;]*m`, "g"), "")
		.split(ROOT)
		.join("<repo>")
		.split(ROOT.split(sep).join("/"))
		.join("<repo>")
		.split(home)
		.join("~");
}

function version(cmd: string[], cwd = "."): string {
	try {
		const r = run(cmd, cwd, 60_000);
		return r.code === 0
			? (r.out.trim().split("\n")[0] ?? "").trim()
			: "not available";
	} catch {
		return "not available";
	}
}

/** `test name ... ok` lines, grouped by the test binary cargo announces. */
/** `test <name> ... ok` lines of one cargo test target, under `group`. */
function parseCargo(out: string, group: string): TestResult[] {
	const results: TestResult[] = [];
	for (const line of out.split("\n")) {
		const m = line.match(/^test (.+?) \.\.\. (ok|FAILED|ignored)/);
		if (m?.[1] && m[2]) {
			results.push({
				id: `${group}::${m[1]}`,
				status: m[2] === "ok" ? "pass" : m[2] === "ignored" ? "skip" : "fail",
			});
		}
	}
	return results;
}

/**
 * Runs a crate's tests one target at a time, so each result is filed under
 * the target that ran it (cargo prints the target on stderr and the results
 * on stdout, so a single run can't be split reliably): the unit tests, each
 * tests/*.rs file, and the doc tests of a library.
 */
function cargoTests(
	dir: string,
	crate: string,
	timeoutMs: number,
): { ran: Ran; tests: TestResult[] } {
	const hasLib = existsSync(join(ROOT, dir, "src", "lib.rs"));
	const targets: { args: string[]; group: string }[] = [
		{ args: hasLib ? ["--lib", "--bins"] : ["--bins"], group: `${crate}/unit` },
		...readdirSync(join(ROOT, dir, "tests"))
			.filter((f) => f.endsWith(".rs"))
			.sort()
			.map((f) => {
				const name = f.slice(0, -3);
				return { args: ["--test", name], group: `${crate}/${name}` };
			}),
		...(hasLib ? [{ args: ["--doc"], group: `${crate}/doc` }] : []),
	];
	const ran: Ran = { code: 0, out: "", ms: 0 };
	const tests: TestResult[] = [];
	for (const t of targets) {
		const r = run([...CARGO, "test", "--locked", ...t.args], dir, timeoutMs);
		if (r.code !== 0 && ran.code === 0) ran.code = r.code;
		ran.out += `${r.out}\n`;
		ran.ms += r.ms;
		tests.push(...parseCargo(r.out, t.group));
	}
	return { ran, tests };
}

/** Bun's `(pass) describe > test` lines, grouped by the file header. */
/**
 * Bun's JUnit report: one <testsuite> per file, nested <testsuite>s per
 * describe block. Ids are `<prefix><file>::<describe> > <test>`. (Bun's
 * console output lists each test only in some environments, so the JUnit
 * file is the record.)
 */
function parseBunJUnit(xml: string, prefix: string): TestResult[] {
	const results: TestResult[] = [];
	const stack: string[] = [];
	let file = "";
	const re =
		/<testsuite\b([^>]*?)(\/?)>|<\/testsuite>|<testcase\b([^>]*?)(\/>|>([\s\S]*?)<\/testcase>)/g;
	for (const m of xml.matchAll(re)) {
		if (m[0].startsWith("</testsuite")) {
			stack.pop();
			continue;
		}
		if (m[0].startsWith("<testsuite")) {
			const name = unescapeXml(m[1]?.match(/\bname="([^"]*)"/)?.[1] ?? "");
			if (m[2] === "/") continue;
			if (stack.length === 0) file = name.replace(/\\/g, "/");
			stack.push(name);
			continue;
		}
		const attrs = m[3] ?? "";
		const body = m[5] ?? "";
		const name = unescapeXml(attrs.match(/\bname="([^"]*)"/)?.[1] ?? "?");
		const status = /<(failure|error)\b/.test(body)
			? "fail"
			: /<skipped\b/.test(body)
				? "skip"
				: "pass";
		const path = [...stack.slice(1), name].join(" > ");
		results.push({ id: `${prefix}${file}::${path}`, status });
	}
	return results;
}

function parseGo(out: string, prefix = "go"): TestResult[] {
	const results: TestResult[] = [];
	for (const line of out.split("\n")) {
		const m = line.match(/^\s*--- (PASS|FAIL|SKIP): (\S+)/);
		if (m?.[1] && m[2]) {
			results.push({
				id: `${prefix}::${m[2]}`,
				status: m[1] === "PASS" ? "pass" : m[1] === "FAIL" ? "fail" : "skip",
			});
		}
	}
	return results;
}

function parsePython(out: string): TestResult[] {
	const results: TestResult[] = [];
	for (const line of out.split("\n")) {
		const m = line.match(
			/^(test\w+) \(([\w.]+)\)(?: \.\.\.)? ?.*?\.\.\. (ok|FAIL|ERROR|skipped)/,
		);
		if (m?.[1] && m[2] && m[3]) {
			results.push({
				id: `python::${m[2]}.${m[1]}`,
				status: m[3] === "ok" ? "pass" : m[3] === "skipped" ? "skip" : "fail",
			});
		}
	}
	return results;
}

/** JUnit XML (PHPUnit, Gradle): one result per <testcase>. */
function parseJUnit(xml: string, prefix: string): TestResult[] {
	const results: TestResult[] = [];
	const re = /<testcase\b([^>]*?)(\/>|>([\s\S]*?)<\/testcase>)/g;
	for (const m of xml.matchAll(re)) {
		const attrs = m[1] ?? "";
		const body = m[3] ?? "";
		const name = attrs.match(/\bname="([^"]*)"/)?.[1] ?? "?";
		const cls = attrs.match(/\bclass(?:name)?="([^"]*)"/)?.[1] ?? "";
		const status = /<(failure|error)\b/.test(body)
			? "fail"
			: /<skipped\b/.test(body)
				? "skip"
				: "pass";
		results.push({ id: `${prefix}${cls}::${unescapeXml(name)}`, status });
	}
	return results;
}

function unescapeXml(s: string): string {
	return s
		.replace(/&quot;/g, '"')
		.replace(/&apos;/g, "'")
		.replace(/&lt;/g, "<")
		.replace(/&gt;/g, ">")
		.replace(/&amp;/g, "&");
}

function suite(
	name: string,
	language: string,
	command: string,
	ran: Ran,
	tests: TestResult[],
	extra: Partial<Suite> = {},
): Suite {
	const count = (s: TestResult["status"]) =>
		tests.filter((t) => t.status === s).length;
	const failed = count("fail");
	return {
		name,
		language,
		command,
		exitCode: ran.code,
		ms: ran.ms,
		passed: count("pass"),
		failed,
		skipped: count("skip"),
		ok: ran.code === 0 && failed === 0 && tests.length > 0,
		tests,
		tail: ran.code === 0 ? "" : ran.out.split("\n").slice(-40).join("\n"),
		...extra,
	};
}

function gate(name: string, command: string, ran: Ran): Gate {
	return {
		name,
		command,
		ok: ran.code === 0,
		ms: ran.ms,
		tail: ran.code === 0 ? "" : ran.out.split("\n").slice(-20).join("\n"),
	};
}

/** SHA-256 over every file a suite tests, so two runs can be compared. */
function fingerprint(): { sha256: string; files: number } {
	const dirs = [
		"src",
		"tests",
		"fleet/agent",
		"fleet/server",
		"fleet/tests",
		"tools/strokepack/src",
		"tools/strokepack/tests",
		"tools/strokepack/Cargo.lock",
		"tools/sfi/go",
		"tools/sfi/rust/src",
		"tools/sfi/rust/tests",
		"tools/sfi/python/sfi.py",
		"tools/sfi/python/test_sfi.py",
		"tools/sfi/php/src",
		"tools/sfi/php/tests",
		"tools/sfi/java/src",
		"formal/Formal",
		"docs/sfi/vectors.json",
		"tools/sfi-v3",
		"tools/packages",
		"tools/strokepack/Cargo.toml",
	];
	const skip = new Set([
		"node_modules",
		"target",
		"build",
		"dist",
		".lake",
		"__pycache__",
		"vendor",
		".mypy_cache",
		".ruff_cache",
		".pytest_cache",
		".phpunit.cache",
	]);
	const files: string[] = [];
	const walk = (p: string) => {
		const abs = join(ROOT, p);
		if (!existsSync(abs)) return;
		if (statSync(abs).isDirectory()) {
			for (const e of readdirSync(abs)) {
				if (!skip.has(e)) walk(`${p}/${e}`);
			}
		} else {
			files.push(p);
		}
	};
	for (const d of dirs) walk(d);
	files.sort();
	const h = createHash("sha256");
	for (const f of files) {
		// Line endings are normalised: a Windows checkout and a Linux copy
		// of the same commit hash the same.
		const text = readFileSync(join(ROOT, f))
			.toString("latin1")
			.replace(/\r\n/g, "\n");
		h.update(
			`${f}\0${createHash("sha256").update(text, "latin1").digest("hex")}\n`,
		);
	}
	return { sha256: h.digest("hex"), files: files.length };
}

/** The libraries for word index files (docs/index-format.md). */
const WORD_INDEX = "tools/sfi-v3";

function wordIndexGates(): Gate[] {
	const fmt = run(["gofmt", "-l", "."], `${WORD_INDEX}/go`);
	return [
		gate(
			"rustfmt (word index library)",
			"cargo fmt --check",
			run([...CARGO, "fmt", "--check"], `${WORD_INDEX}/rust`),
		),
		gate(
			"clippy -D warnings (word index library)",
			"cargo clippy --locked --all-targets -- -D warnings",
			run(
				[
					...CARGO,
					"clippy",
					"--locked",
					"--all-targets",
					"--",
					"-D",
					"warnings",
				],
				`${WORD_INDEX}/rust`,
			),
		),
		gate(
			"go vet (word index library)",
			"go vet ./...",
			run(["go", "vet", "./..."], `${WORD_INDEX}/go`),
		),
		gate("gofmt (word index library)", "gofmt -l .", {
			...fmt,
			code: fmt.code === 0 && fmt.out.trim() === "" ? 0 : 1,
		}),
		gate(
			"PHPStan (word index library)",
			"php vendor/bin/phpstan analyse",
			run(
				["php", "vendor/bin/phpstan", "analyse", "--no-progress"],
				`${WORD_INDEX}/php`,
			),
		),
	];
}

function wordIndexSuites(): Suite[] {
	const name = "Word index library";
	const fresh = (path: string) => {
		mkdirSync(join(ROOT, "reports"), { recursive: true });
		rmSync(path, { force: true });
		return path;
	};
	const read = (path: string) =>
		existsSync(path) ? readFileSync(path, "utf8") : "";

	const rust = cargoTests(`${WORD_INDEX}/rust`, "sfi3-rust", 900_000);
	const go = run(["go", "test", "-v", "./..."], `${WORD_INDEX}/go`);
	const pyXml = fresh(join(ROOT, "reports", `.pytest-${OS}.xml`));
	const py = run(
		[
			IS_WINDOWS ? "python" : LINUX_PY3,
			"-m",
			"pytest",
			"-q",
			`--junitxml=${pyXml}`,
		],
		`${WORD_INDEX}/python`,
	);
	const phpXml = fresh(join(ROOT, "reports", `.phpunit3-${OS}.xml`));
	const php = run(
		["php", "vendor/bin/phpunit", "--log-junit", phpXml],
		`${WORD_INDEX}/php`,
	);
	const javaDir = join(ROOT, WORD_INDEX, "java");
	const java = run(
		IS_WINDOWS
			? [
					"cmd",
					"/c",
					join(javaDir, "mvnw.cmd"),
					"-B",
					"-ntp",
					"clean",
					"verify",
				]
			: ["sh", "./mvnw", "-B", "-ntp", "clean", "verify"],
		`${WORD_INDEX}/java`,
	);
	const javaRes = join(javaDir, "target", "surefire-reports");
	const javaTests = existsSync(javaRes)
		? readdirSync(javaRes)
				.filter((f) => f.endsWith(".xml"))
				.flatMap((f) => parseJUnit(read(join(javaRes, f)), "java3/"))
		: [];
	return [
		suite(name, "Rust", "cargo test --locked", rust.ran, rust.tests),
		suite(name, "Go", "go test -v ./...", go, parseGo(go.out, "go3")),
		suite(name, "Python", "pytest", py, parseJUnit(read(pyXml), "python3/")),
		suite(
			name,
			"PHP",
			"php vendor/bin/phpunit",
			php,
			parseJUnit(read(phpXml), "php3/"),
		),
		suite(name, "Java", "./mvnw verify", java, javaTests),
	];
}

function collect(): RunRecord {
	const started = new Date().toISOString();
	const gates: Gate[] = [];
	const suites: Suite[] = [];
	const step = (s: string) => process.stderr.write(`[collect] ${s}\n`);

	step("quality gates");
	gates.push(
		gate(
			"Biome (lint + format)",
			"bunx biome check .",
			run(["bunx", "biome", "check", "."], "."),
		),
	);
	gates.push(
		gate(
			"TypeScript type check",
			"bunx tsc --noEmit -p .",
			run(["bunx", "tsc", "--noEmit", "-p", "."], "."),
		),
	);
	gates.push(
		gate(
			"rustfmt (strokepack)",
			"cargo fmt --check",
			run([...CARGO, "fmt", "--check"], "tools/strokepack"),
		),
	);
	gates.push(
		gate(
			"clippy -D warnings (strokepack)",
			"cargo clippy --locked --all-targets -- -D warnings",
			run(
				[
					...CARGO,
					"clippy",
					"--locked",
					"--all-targets",
					"--",
					"-D",
					"warnings",
				],
				"tools/strokepack",
			),
		),
	);
	gates.push(
		gate(
			"rustfmt (SFI reader)",
			"cargo fmt --check",
			run([...CARGO, "fmt", "--check"], "tools/sfi/rust"),
		),
	);
	gates.push(
		gate(
			"clippy -D warnings (SFI reader)",
			"cargo clippy --locked --all-targets -- -D warnings",
			run(
				[
					...CARGO,
					"clippy",
					"--locked",
					"--all-targets",
					"--",
					"-D",
					"warnings",
				],
				"tools/sfi/rust",
			),
		),
	);
	gates.push(
		gate("go vet", "go vet ./...", run(["go", "vet", "./..."], "tools/sfi/go")),
	);
	const fmt = run(["gofmt", "-l", "."], "tools/sfi/go");
	gates.push(
		gate("gofmt", "gofmt -l .", {
			...fmt,
			code: fmt.code === 0 && fmt.out.trim() === "" ? 0 : 1,
		}),
	);

	gates.push(...wordIndexGates());

	step("strokepack: release build (the TypeScript and fleet suites drive it)");
	gates.push(
		gate(
			"strokepack release build",
			"cargo build --release --locked",
			run([...CARGO, "build", "--release", "--locked"], "tools/strokepack"),
		),
	);

	step("strokepack (Rust): unit and end-to-end scenario tests");
	const sp = cargoTests("tools/strokepack", "strokepack", 1_800_000);
	let r = sp.ran;
	suites.push(
		suite("strokepack CLI", "Rust", "cargo test --locked", r, sp.tests),
	);

	step("SFI reader (Rust)");
	const sfi = cargoTests("tools/sfi/rust", "sfi-rust", 900_000);
	r = sfi.ran;
	suites.push(suite("SFI reader", "Rust", "cargo test --locked", r, sfi.tests));

	step("TypeScript library and wrapper");
	const junitTs = join(ROOT, "reports", `.bun-${OS}.xml`);
	rmSync(junitTs, { force: true });
	r = run(
		["bun", "test", "--reporter=junit", `--reporter-outfile=${junitTs}`],
		".",
	);
	suites.push(
		suite(
			"Library and strokepack wrapper",
			"TypeScript",
			"bun test",
			r,
			parseBunJUnit(
				existsSync(junitTs) ? readFileSync(junitTs, "utf8") : "",
				"ts/",
			),
		),
	);

	step("fleet module");
	const junitFleet = join(ROOT, "reports", `.bun-fleet-${OS}.xml`);
	rmSync(junitFleet, { force: true });
	r = run(
		["bun", "test", "--reporter=junit", `--reporter-outfile=${junitFleet}`],
		"fleet",
	);
	suites.push(
		suite(
			"Fleet module",
			"TypeScript",
			"(cd fleet && bun test)",
			r,
			parseBunJUnit(
				existsSync(junitFleet) ? readFileSync(junitFleet, "utf8") : "",
				"fleet/",
			),
		),
	);

	step("SFI reader (Go)");
	r = run(["go", "test", "-v", "./..."], "tools/sfi/go");
	suites.push(suite("SFI reader", "Go", "go test -v ./...", r, parseGo(r.out)));

	step("SFI reader (Python)");
	const py = IS_WINDOWS ? "python" : LINUX_PY;
	r = run([py, "-m", "unittest", "-v", "test_sfi"], "tools/sfi/python");
	suites.push(
		suite(
			"SFI reader",
			"Python",
			"python -m unittest -v",
			r,
			parsePython(r.out),
		),
	);

	step("SFI reader (PHP)");
	const junitPhp = join(ROOT, "reports", `.phpunit-${OS}.xml`);
	mkdirSync(join(ROOT, "reports"), { recursive: true });
	r = run(
		["php", "vendor/bin/phpunit", "--log-junit", junitPhp],
		"tools/sfi/php",
	);
	const phpXml = existsSync(junitPhp) ? readFileSync(junitPhp, "utf8") : "";
	suites.push(
		suite(
			"SFI reader",
			"PHP",
			"php vendor/bin/phpunit",
			r,
			parseJUnit(phpXml, "php/"),
		),
	);

	step("SFI reader (Java)");
	rmSync(join(ROOT, "tools/sfi/java/build/test-results"), {
		recursive: true,
		force: true,
	});
	r = run(
		IS_WINDOWS
			? [
					"cmd",
					"/c",
					join(ROOT, "tools/sfi/java/gradlew.bat"),
					"test",
					"--offline",
					"-q",
					"--rerun-tasks",
				]
			: ["./gradlew", "test", "-q", "--rerun-tasks"],
		"tools/sfi/java",
	);
	const resDir = join(ROOT, "tools/sfi/java/build/test-results/test");
	const javaTests = existsSync(resDir)
		? readdirSync(resDir)
				.filter((f) => f.endsWith(".xml"))
				.flatMap((f) =>
					parseJUnit(readFileSync(join(resDir, f), "utf8"), "java/"),
				)
		: [];
	suites.push(suite("SFI reader", "Java", "./gradlew test", r, javaTests));

	step("word index libraries (Rust, Go, Python, PHP, Java)");
	suites.push(...wordIndexSuites());

	step("Lean 4 proofs");
	const lake = join(
		homedir(),
		".elan",
		"bin",
		IS_WINDOWS ? "lake.exe" : "lake",
	);
	if (existsSync(lake)) {
		r = run([lake, "build", "Formal"], "formal", 3_600_000);
		const sorry = readdirSync(join(ROOT, "formal/Formal"))
			.filter((f) => f.endsWith(".lean"))
			.filter((f) => {
				const text = readFileSync(join(ROOT, "formal/Formal", f), "utf8");
				// No `sorry`, and no axiom of our own anywhere.
				return /\bsorry\b/.test(text) || /^\s*axiom\s/m.test(text);
			});
		const ax = run(
			[lake, "env", "lean", "../tools/report/axioms.lean"],
			"formal",
			600_000,
		);
		const axioms = [
			...ax.out.matchAll(
				/'([\w.]+)' (?:depends on axioms: \[([^\]]*)\]|does not depend on any axioms)/g,
			),
		].map((m) => ({
			theorem: m[1] ?? "",
			axioms: (m[2] ?? "")
				.split(",")
				.map((a) => a.trim())
				.filter(Boolean),
		}));
		const standard = new Set(["propext", "Classical.choice", "Quot.sound"]);
		const clean =
			axioms.length > 0 &&
			axioms.every((a) => a.axioms.every((x) => standard.has(x)));
		const files = readdirSync(join(ROOT, "formal/Formal")).filter((f) =>
			f.endsWith(".lean"),
		);
		const tests: TestResult[] = files.map((f) => ({
			id: `lean::${f}`,
			status: r.code === 0 && !sorry.includes(f) ? "pass" : "fail",
		}));
		suites.push(
			suite("Formal proofs", "Lean 4", "lake build Formal", r, tests, {
				lean: {
					sorryFiles: sorry,
					axioms,
					onlyStandardAxioms: clean && ax.code === 0,
				},
			}),
		);
	} else {
		suites.push({
			name: "Formal proofs",
			language: "Lean 4",
			command: "lake build Formal",
			exitCode: -1,
			ms: 0,
			passed: 0,
			failed: 0,
			skipped: 0,
			ok: false,
			notRun: "Lean is not installed on this machine",
			tests: [],
			tail: "",
		});
	}

	return {
		platform: OS,
		os: `${platform()} ${release()} ${arch()}`,
		started,
		finished: new Date().toISOString(),
		fingerprint: fingerprint(),
		tools: {
			rustc: version([...RUSTC, "--version"], "tools/strokepack"),
			cargo: version([...CARGO, "--version"], "tools/strokepack"),
			bun: `bun ${Bun.version}`,
			go: version(["go", "version"]),
			python: version([py, "--version"]),
			php: version(["php", "--version"]),
			java: version(
				IS_WINDOWS ? ["cmd", "/c", "java", "-version"] : ["java", "-version"],
			),
			lean: existsSync(lake)
				? version([lake, "env", "lean", "--version"], "formal")
				: "not installed",
		},
		gates,
		suites,
	};
}

mkdirSync(join(ROOT, "reports"), { recursive: true });
const record = collect();
const outFile = join(ROOT, "reports", `results-${OS}.json`);
await Bun.write(outFile, `${JSON.stringify(record, null, "\t")}\n`);
const bad = [
	...record.gates.filter((g) => !g.ok),
	...record.suites.filter((s) => !s.ok && !s.notRun),
];
process.stderr.write(
	`[collect] wrote ${relative(ROOT, outFile)}: ${record.suites.reduce((n, s) => n + s.passed, 0)} passed, ` +
		`${record.suites.reduce((n, s) => n + s.failed, 0)} failed, ${bad.length} gate or suite problems\n`,
);
process.exitCode = bad.length === 0 ? 0 : 1;
