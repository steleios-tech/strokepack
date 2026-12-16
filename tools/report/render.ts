/**
 * Renders the test and verification report from the run records that
 * `collect.ts` wrote (reports/results-<platform>.json) and the scenario
 * catalogue (scenarios.ts).
 *
 *   bun run tools/report/render.ts      -> reports/test-report.html
 *
 * Every number and every pass mark is computed from the records. A
 * scenario counts as passed on a platform only when every test it names
 * was found in that platform's run and passed.
 */
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { GROUPS, RATIONALE, SCENARIOS, type Scenario } from "./scenarios.ts";
import type { Platform, RunRecord, Suite, TestResult } from "./types.ts";

const ROOT = join(import.meta.dir, "..", "..");
const PLATFORMS: Platform[] = ["linux", "windows"];
const LABEL: Record<Platform, string> = { linux: "Linux", windows: "Windows" };

const runs = PLATFORMS.flatMap((p) => {
	const f = join(ROOT, "reports", `results-${p}.json`);
	return existsSync(f)
		? [JSON.parse(readFileSync(f, "utf8")) as RunRecord]
		: [];
});
if (runs.length === 0) {
	throw new Error(
		"no run records in reports/: run tools/report/collect.ts first",
	);
}

const esc = (s: string) =>
	s
		.replace(/&/g, "&amp;")
		.replace(/</g, "&lt;")
		.replace(/>/g, "&gt;")
		.replace(/"/g, "&quot;");
/** Inline `code` in catalogue text. */
const md = (s: string) => esc(s).replace(/`([^`]+)`/g, "<code>$1</code>");
const fmtInt = (n: number) => n.toLocaleString("en-GB");
const secs = (ms: number) =>
	ms < 1000 ? `${ms} ms` : `${(ms / 1000).toFixed(1)} s`;

type Verdict = "pass" | "fail" | "notrun";

function allTests(run: RunRecord): TestResult[] {
	return run.suites.flatMap((s) => s.tests);
}

function evidenceResult(run: RunRecord, pattern: string) {
	const matched = allTests(run).filter((t) => t.id.includes(pattern));
	const passed = matched.filter((t) => t.status === "pass").length;
	const failed = matched.filter((t) => t.status === "fail").length;
	const skipped = matched.filter((t) => t.status === "skip").length;
	const verdict: Verdict =
		matched.length === 0 || passed === 0
			? "notrun"
			: failed > 0 || skipped > 0
				? "fail"
				: "pass";
	return { matched, passed, failed, skipped, verdict };
}

function scenarioVerdict(run: RunRecord, s: Scenario): Verdict {
	const v = s.evidence.map((e) => evidenceResult(run, e.pattern).verdict);
	return v.includes("fail") ? "fail" : v.includes("notrun") ? "notrun" : "pass";
}

const badge = (v: Verdict | boolean, text?: string) => {
	const k = v === true ? "pass" : v === false ? "fail" : v;
	const t =
		text ?? (k === "pass" ? "Passed" : k === "fail" ? "Failed" : "Not run");
	return `<span class="badge ${k}">${esc(t)}</span>`;
};

const totals = (run: RunRecord) => ({
	passed: run.suites.reduce((n, s) => n + s.passed, 0),
	failed: run.suites.reduce((n, s) => n + s.failed, 0),
	skipped: run.suites.reduce((n, s) => n + s.skipped, 0),
	suitesOk: run.suites.filter((s) => s.ok).length,
	suitesNotRun: run.suites.filter((s) => s.notRun).length,
	gatesOk: run.gates.filter((g) => g.ok).length,
});

const sameCode =
	runs.length > 1 &&
	runs.every((r) => r.fingerprint.sha256 === runs[0]?.fingerprint.sha256);
const generated = new Date()
	.toISOString()
	.replace("T", " ")
	.replace(/\.\d+Z$/, " UTC");

function summary(): string {
	const cards = runs
		.map((r) => {
			const t = totals(r);
			const scen = SCENARIOS.filter(
				(s) => scenarioVerdict(r, s) === "pass",
			).length;
			const allOk =
				t.failed === 0 &&
				t.gatesOk === r.gates.length &&
				t.suitesOk + t.suitesNotRun === r.suites.length;
			return `<div class="card">
	<div class="card-head"><h3>${LABEL[r.platform]}</h3>${badge(allOk, allOk ? "All checks passed" : "Problems found")}</div>
	<div class="os">${esc(r.os)}</div>
	<dl class="kpis">
		<div><dt>Tests passed</dt><dd>${fmtInt(t.passed)}</dd></div>
		<div><dt>Failed</dt><dd class="${t.failed ? "bad" : ""}">${fmtInt(t.failed)}</dd></div>
		<div><dt>Skipped</dt><dd>${fmtInt(t.skipped)}</dd></div>
		<div><dt>Scenarios</dt><dd>${scen} / ${SCENARIOS.length}</dd></div>
		<div><dt>Suites</dt><dd>${t.suitesOk} / ${r.suites.length - t.suitesNotRun}</dd></div>
		<div><dt>Quality gates</dt><dd>${t.gatesOk} / ${r.gates.length}</dd></div>
	</dl>
	<div class="when">Run ${esc(r.started.replace("T", " ").slice(0, 16))} UTC · ${secs(Date.parse(r.finished) - Date.parse(r.started))}</div>
</div>`;
		})
		.join("\n");
	const fp = runs
		.map(
			(r) =>
				`<tr><td>${LABEL[r.platform]}</td><td><code>${r.fingerprint.sha256}</code></td><td>${fmtInt(r.fingerprint.files)}</td></tr>`,
		)
		.join("");
	return `<section id="summary">
<h2>1. Summary</h2>
<div class="cards">${cards}</div>
<p class="note">${
		runs.length > 1
			? sameCode
				? "Both platforms tested <strong>identical sources</strong>: the source fingerprints below match."
				: "<strong>The platforms tested different sources</strong>: the fingerprints below differ, so the runs are not directly comparable."
			: "Only one platform has a run record."
	}</p>
<table class="compact"><thead><tr><th>Platform</th><th>Source fingerprint (SHA-256)</th><th>Files</th></tr></thead><tbody>${fp}</tbody></table>
</section>`;
}

function method(): string {
	return `<section id="method">
<h2>2. Scope and method</h2>
<p>This report covers <strong>strokepack</strong>, a command-line tool that packs, encrypts, signs and verifies software updates for device fleets, and the components tested with it: the TypeScript wrapper and fleet module, the sealed-index readers in six languages, and the Lean 4 models of the core rules.</p>
<ul>
	<li><strong>End-to-end scenarios run the real binary.</strong> The Rust scenario tests build <code>strokepack</code> and drive it as a device would: separate processes, real files, real keys. After each refused step they compare the device's files byte for byte with a snapshot taken before it.</li>
	<li><strong>Results are machine-collected.</strong> <code>tools/report/collect.ts</code> runs every suite and quality gate (the dependency audits run in CI) and reads each runner's own per-test results: its console output, or its JUnit file for Bun and PHPUnit; <code>tools/report/render.ts</code> produces this page from those records. No count is entered by hand.</li>
	<li><strong>A scenario passes on a platform only if every test it names ran there and passed.</strong> A named test that did not run marks the scenario <em>Not run</em>, not passed.</li>
	<li><strong>Source fingerprint.</strong> A SHA-256 over every tested source file (line endings normalised), so runs on different machines can be matched to the same code.</li>
</ul>
<h3>Reproducing these results</h3>
<p>From a clean clone, with the toolchains listed in section 3:</p>
<pre><code>bun install --frozen-lockfile
(cd tools/sfi/php &amp;&amp; composer install)
(cd tools/sfi-v3/php &amp;&amp; composer install)
python3 -m venv /tmp/sfi-py &amp;&amp; /tmp/sfi-py/bin/pip install --require-hashes -r tools/sfi/python/requirements.txt
python3 -m venv /tmp/sfi-py3 &amp;&amp; /tmp/sfi-py3/bin/pip install --require-hashes -r tools/sfi-v3/python/requirements.txt -r tools/sfi-v3/python/requirements-test.txt
(cd formal &amp;&amp; lake exe cache get)    # Mathlib's prebuilt cache
bun run tools/report/collect.ts       # every suite and gate on this machine
bun run tools/report/render.ts        # writes reports/test-report.html</code></pre>
<p>On Windows the Python reader runs with the <code>python</code> on the PATH. Each suite can also be run on its own with the command listed in section 5. CONTRIBUTING.md lists the same gates in CI order.</p>
</section>`;
}

function environment(): string {
	const keys = [...new Set(runs.flatMap((r) => Object.keys(r.tools)))];
	const head = runs.map((r) => `<th>${LABEL[r.platform]}</th>`).join("");
	const rows = keys
		.map(
			(k) =>
				`<tr><td>${esc(k)}</td>${runs.map((r) => `<td>${esc(r.tools[k] ?? "")}</td>`).join("")}</tr>`,
		)
		.join("");
	return `<section id="environment">
<h2>3. Test environment</h2>
<table class="compact"><thead><tr><th>Tool</th>${head}</tr></thead><tbody>
<tr><td>Operating system</td>${runs.map((r) => `<td>${esc(r.os)}</td>`).join("")}</tr>
${rows}</tbody></table>
<p class="note">The Linux run is Ubuntu 24.04 under WSL 2. The continuous-integration workflow (<code>.github/workflows/ci.yml</code>) runs the same suites on GitHub's Ubuntu runners.</p>
</section>`;
}

function scenarios(): string {
	const index = SCENARIOS.map(
		(s) =>
			`<tr><td><a href="#${s.id}">${s.id}</a></td><td>${esc(s.title)}</td><td>${esc(s.group)}</td>${runs
				.map((r) => `<td>${badge(scenarioVerdict(r, s))}</td>`)
				.join("")}</tr>`,
	).join("");
	const groups = GROUPS.map((g) => {
		const items = SCENARIOS.filter((s) => s.group === g)
			.map((s) => {
				const ev = s.evidence
					.map((e) => {
						const cells = runs
							.map((r) => {
								const x = evidenceResult(r, e.pattern);
								return `<td>${badge(x.verdict, x.verdict === "notrun" ? "Not run" : `${x.passed}/${x.matched.length}`)}</td>`;
							})
							.join("");
						const names = [
							...new Set(
								runs.flatMap((r) =>
									evidenceResult(r, e.pattern).matched.map((t) => t.id),
								),
							),
						];
						return `<tr><td>${esc(e.label)}<details><summary>${names.length} test${names.length === 1 ? "" : "s"}</summary><ul class="tests">${names
							.map((n) => `<li><code>${esc(n)}</code></li>`)
							.join("")}</ul></details></td>${cells}</tr>`;
					})
					.join("");
				return `<article class="scenario" id="${s.id}">
	<header><span class="sid">${s.id}</span><h4>${esc(s.title)}</h4><div class="verdicts">${runs
		.map(
			(r) =>
				`<span class="pl">${LABEL[r.platform]}</span>${badge(scenarioVerdict(r, s))}`,
		)
		.join("")}</div></header>
	<p>${md(s.summary)}</p>
	<div class="cols">
		<div><h5>Steps</h5><ol>${s.steps.map((x) => `<li>${md(x)}</li>`).join("")}</ol></div>
		<div><h5>Edge cases covered</h5><ul>${s.edgeCases.map((x) => `<li>${md(x)}</li>`).join("")}</ul>
		${s.failClosed ? `<h5>Fail-closed check</h5><p>${md(s.failClosed)}</p>` : ""}
		${s.proofs ? `<h5>Formal model</h5><p>${s.proofs.map((p) => `<code>formal/Formal/${esc(p)}</code>`).join(", ")}</p>` : ""}</div>
	</div>
	${RATIONALE[s.id] ? `<div class="why"><h5>Design rationale</h5><ul>${(RATIONALE[s.id] ?? []).map((x) => `<li>${md(x)}</li>`).join("")}</ul></div>` : ""}
	<h5>Evidence</h5>
	<table class="compact ev"><thead><tr><th>Tests</th>${runs.map((r) => `<th>${LABEL[r.platform]}</th>`).join("")}</tr></thead><tbody>${ev}</tbody></table>
</article>`;
			})
			.join("\n");
		return `<h3>${esc(g)}</h3>${items}`;
	}).join("\n");
	return `<section id="scenarios">
<h2>4. Scenarios</h2>
<table class="compact"><thead><tr><th>ID</th><th>Scenario</th><th>Area</th>${runs
		.map((r) => `<th>${LABEL[r.platform]}</th>`)
		.join("")}</tr></thead><tbody>${index}</tbody></table>
${groups}
</section>`;
}

function suites(): string {
	const names = [
		...new Map(
			runs.flatMap((r) =>
				r.suites.map((s) => [`${s.language}|${s.name}`, s] as const),
			),
		).values(),
	];
	const find = (r: RunRecord, s: Suite) =>
		r.suites.find((x) => x.language === s.language && x.name === s.name);
	const rows = names
		.map((s) => {
			const cells = runs
				.map((r) => {
					const x = find(r, s);
					if (!x) return `<td colspan="3">—</td>`;
					if (x.notRun)
						return `<td colspan="3">${badge("notrun")} <span class="muted">${esc(x.notRun)}</span></td>`;
					return `<td class="num">${fmtInt(x.passed)}</td><td class="num ${x.failed ? "bad" : ""}">${fmtInt(x.failed)}</td><td>${badge(x.ok)}</td>`;
				})
				.join("");
			return `<tr><td>${esc(s.language)}</td><td>${esc(s.name)}</td><td><code>${esc(s.command)}</code></td>${cells}</tr>`;
		})
		.join("");
	const gateNames = [
		...new Set(runs.flatMap((r) => r.gates.map((g) => g.name))),
	];
	const gates = gateNames
		.map((n) => {
			const cmd =
				runs.flatMap((r) => r.gates.filter((g) => g.name === n))[0]?.command ??
				"";
			return `<tr><td>${esc(n)}</td><td><code>${esc(cmd)}</code></td>${runs
				.map((r) => {
					const g = r.gates.find((x) => x.name === n);
					return `<td>${g ? badge(g.ok) : "—"}</td>`;
				})
				.join("")}</tr>`;
		})
		.join("");
	const failures = runs
		.flatMap((r) => [
			...r.gates
				.filter((g) => !g.ok)
				.map((g) => ({ p: r.platform, n: g.name, t: g.tail })),
			...r.suites
				.filter((s) => !s.ok && !s.notRun)
				.map((s) => ({
					p: r.platform,
					n: `${s.language} ${s.name}`,
					t: s.tail,
				})),
		])
		.map(
			(f) =>
				`<details open><summary>${LABEL[f.p]}: ${esc(f.n)}</summary><pre>${esc(f.t)}</pre></details>`,
		)
		.join("");
	return `<section id="suites">
<h2>5. Suites and quality gates</h2>
<table class="compact"><thead><tr><th rowspan="2">Language</th><th rowspan="2">Suite</th><th rowspan="2">Command</th>${runs
		.map((r) => `<th colspan="3">${LABEL[r.platform]}</th>`)
		.join(
			"",
		)}</tr><tr>${runs.map(() => "<th>Passed</th><th>Failed</th><th></th>").join("")}</tr></thead><tbody>${rows}</tbody></table>
<h3>Quality gates</h3>
<table class="compact"><thead><tr><th>Gate</th><th>Command</th>${runs.map((r) => `<th>${LABEL[r.platform]}</th>`).join("")}</tr></thead><tbody>${gates}</tbody></table>
${failures ? `<h3>Failure output</h3>${failures}` : ""}
</section>`;
}

function proofs(): string {
	const lean = runs.map((r) => ({
		r,
		s: r.suites.find((s) => s.language === "Lean 4"),
	}));
	const ran = lean.find((x) => x.s?.lean);
	const files = ran?.s?.tests.map((t) => t.id.replace("lean::", "")) ?? [];
	const per = lean
		.map(({ r, s }) =>
			s?.notRun
				? `<li>${LABEL[r.platform]}: ${badge("notrun")} ${esc(s.notRun)}.</li>`
				: s
					? `<li>${LABEL[r.platform]}: ${badge(s.ok)} <code>lake build Formal</code>; files with <code>sorry</code> or a new <code>axiom</code>: ${s.lean?.sorryFiles.length ? esc(s.lean.sorryFiles.join(", ")) : "none"}; only standard axioms: ${s.lean?.onlyStandardAxioms ? "yes" : "no"}.</li>`
					: "",
		)
		.join("");
	const ax = ran?.s?.lean?.axioms
		.map(
			(a) =>
				`<tr><td><code>${esc(a.theorem)}</code></td><td>${a.axioms.length ? esc(a.axioms.join(", ")) : "none"}</td></tr>`,
		)
		.join("");
	return `<section id="proofs">
<h2>6. Formal proofs (Lean 4)</h2>
<p>The Lean models mirror the Rust rules for signature schemes, hash suites, manifests, trust roots, A/B slots, delta updates, Merkle proofs and the stroke encoding. <code>docs/proofs.md</code> states each theorem and what it assumes.</p>
<ul>${per}</ul>
<p>${files.length} Lean files: ${files.map((f) => `<code>${esc(f)}</code>`).join(", ")}.</p>
${ax ? `<h3>Axioms behind the main theorems</h3><p>Only Lean's standard axioms (<code>propext</code>, <code>Classical.choice</code>, <code>Quot.sound</code>) may appear.</p><table class="compact"><thead><tr><th>Theorem</th><th>Axioms</th></tr></thead><tbody>${ax}</tbody></table>` : ""}
</section>`;
}

function limits(): string {
	return `<section id="limits">
<h2>7. Limits of this evidence</h2>
<ul>
	<li><strong>No external security audit.</strong> strokepack has not been audited. The ML-DSA implementation (RustCrypto <code>ml-dsa</code> 0.1.3) has not been independently audited; NIST ACVP known-answer tests run in the unit suite.</li>
	<li><strong>CNSA 2.0 ready, not certified.</strong> The algorithms are the CNSA 2.0 ones; certification needs FIPS 140-3 validated modules, which strokepack's libraries are not.</li>
	<li><strong>Proofs cover models, not compiled code.</strong> The Rust and TypeScript code is written by hand and checked against the models by tests; nothing proves the binary matches the models. Cryptographic primitives are assumed, not proved.</li>
	<li><strong>Hardware is simulated in these runs.</strong> Hardware device keys and counters are exercised through helper programs that stand in for a TPM, RPMB or secure element. Our physical device testing is not yet fully complete.</li>
	<li><strong>The fleet module is tested in-process.</strong> There is no network fleet server yet (TLS 1.3 with ML-KEM-1024, a database, operator sign-in).</li>
	<li><strong>Documented protocol limits</strong> (see <code>docs/security.md</code>): with a device key but no counter, an older copy of a device's own files is accepted; one state file holds one manifest version, shared by every signer a device trusts; encryption does not hide size.</li>
</ul>
</section>`;
}

function exitCodes(): string {
	const codes: [number, string, string][] = [
		[0, "passed", "Success."],
		[
			1,
			"internal",
			"An internal cryptographic error, such as no system randomness.",
		],
		[2, "usage", "The command line is wrong. Nothing was read or written."],
		[
			10,
			"auth_failed",
			"The input is not valid or not authentic: wrong secret, tampering, or a malformed file.",
		],
		[
			11,
			"key_missing",
			"A needed key or passphrase is missing, of the wrong kind, or invalid.",
		],
		[12, "rollback_refused", "The input is older than the device accepts."],
		[
			13,
			"wrong_base",
			"A delta pack's base is missing, is a delta itself, or doesn't match.",
		],
		[14, "too_large", "An input or an output is over a size limit."],
		[15, "io_error", "A file can't be read or written, or the output exists."],
		[
			17,
			"signature_failed",
			"A signature is missing or doesn't verify, or the manifest doesn't cover this pack.",
		],
		[
			18,
			"manifest_expired",
			"A manifest or trust root has expired, or the clock can't be trusted.",
		],
		[19, "no_valid_slot", "No A/B slot holds a release the device can run."],
	];
	return `<section id="exit-codes">
<h2>Appendix A. strokepack exit codes</h2>
<p>From <code>docs/exit-codes.md</code>. The robustness suite checks that every run exits with one of these.</p>
<table class="compact"><thead><tr><th>Code</th><th>Name</th><th>Meaning</th></tr></thead><tbody>${codes
		.map(
			([c, n, m]) =>
				`<tr><td class="num">${c}</td><td><code>${n}</code></td><td>${esc(m)}</td></tr>`,
		)
		.join("")}</tbody></table>
</section>`;
}

function appendix(): string {
	const body = runs
		.map((r) => {
			const parts = r.suites
				.filter((s) => s.tests.length)
				.map((s) => {
					const items = s.tests
						.map(
							(t) =>
								`<li class="${t.status}"><span>${t.status === "pass" ? "✓" : t.status === "fail" ? "✗" : "–"}</span><code>${esc(t.id)}</code></li>`,
						)
						.join("");
					return `<details><summary>${esc(s.language)} · ${esc(s.name)} — ${fmtInt(s.tests.length)} tests</summary><ul class="all">${items}</ul></details>`;
				})
				.join("");
			return `<h3>${LABEL[r.platform]}</h3>${parts}`;
		})
		.join("");
	return `<section id="all-tests">
<h2>Appendix B. Every test, by platform</h2>
<p>The full list of test results as recorded, ✓ passed, ✗ failed, – skipped.</p>
${body}
</section>`;
}

const CSS = `
:root{--ink:#1b1f24;--muted:#5b6470;--line:#d9dee4;--soft:#f5f7f9;--accent:#1f4e79;--pass:#1a7f37;--passbg:#e6f4ea;--fail:#b42318;--failbg:#fdecea;--nr:#8a6d00;--nrbg:#fff6d6}
*{box-sizing:border-box}
body{margin:0;font:15px/1.55 -apple-system,"Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif;color:var(--ink);background:#fff}
main{max-width:1080px;margin:0 auto;padding:40px 32px 80px}
header.top{border-bottom:3px solid var(--accent);padding-bottom:20px;margin-bottom:28px}
header.top h1{margin:0 0 6px;font-size:28px;letter-spacing:-.01em}
header.top .sub{color:var(--muted)}
nav.toc{background:var(--soft);border:1px solid var(--line);border-radius:6px;padding:12px 18px;margin-bottom:32px;font-size:14px}
nav.toc a{color:var(--accent);text-decoration:none;margin-right:16px;white-space:nowrap}
h2{font-size:21px;margin:44px 0 14px;padding-bottom:6px;border-bottom:1px solid var(--line)}
h3{font-size:17px;margin:28px 0 10px;color:var(--accent)}
h4{margin:0;font-size:16px}
h5{margin:14px 0 6px;font-size:12px;text-transform:uppercase;letter-spacing:.06em;color:var(--muted)}
code{font:12.5px/1.4 ui-monospace,"Cascadia Code",Consolas,monospace;background:var(--soft);padding:1px 4px;border-radius:3px;word-break:break-word}
pre{background:#0f1720;color:#e6edf3;padding:14px 16px;border-radius:6px;overflow:auto;font-size:12.5px}
pre code{background:none;color:inherit;padding:0}
table{border-collapse:collapse;width:100%;margin:10px 0 18px}
th,td{border-bottom:1px solid var(--line);padding:7px 9px;text-align:left;vertical-align:top}
th{background:var(--soft);font-size:12.5px;text-transform:uppercase;letter-spacing:.04em;color:var(--muted)}
td.num{text-align:right;font-variant-numeric:tabular-nums}
.bad{color:var(--fail);font-weight:600}
.muted,.note{color:var(--muted)}
.note{font-size:14px}
.badge{display:inline-block;font-size:12px;font-weight:600;padding:2px 9px;border-radius:999px;white-space:nowrap}
.badge.pass{background:var(--passbg);color:var(--pass)}
.badge.fail{background:var(--failbg);color:var(--fail)}
.badge.notrun{background:var(--nrbg);color:var(--nr)}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(320px,1fr));gap:16px}
.card{border:1px solid var(--line);border-radius:8px;padding:16px 18px}
.card-head{display:flex;justify-content:space-between;align-items:center}
.card h3{margin:0;color:var(--ink)}
.card .os,.card .when{color:var(--muted);font-size:13px}
.kpis{display:grid;grid-template-columns:repeat(3,1fr);gap:10px;margin:14px 0}
.kpis div{background:var(--soft);border-radius:6px;padding:8px 10px}
.kpis dt{font-size:11.5px;color:var(--muted);text-transform:uppercase;letter-spacing:.04em}
.kpis dd{margin:2px 0 0;font-size:20px;font-weight:650;font-variant-numeric:tabular-nums}
.scenario{border:1px solid var(--line);border-left:4px solid var(--accent);border-radius:6px;padding:16px 18px;margin:16px 0;break-inside:avoid}
.scenario header{display:flex;gap:12px;align-items:baseline;flex-wrap:wrap}
.scenario .sid{font-weight:700;color:var(--accent)}
.scenario .verdicts{margin-left:auto;display:flex;gap:6px;align-items:center}
.scenario .pl{font-size:12px;color:var(--muted);margin-left:6px}
.why{background:var(--soft);border-radius:6px;padding:4px 16px 8px;margin-top:12px}.why ul{margin:0;padding-left:20px}.why li{margin:5px 0}
.cols{display:grid;grid-template-columns:3fr 2fr;gap:24px}
.cols ol,.cols ul{margin:0;padding-left:20px}
.cols li{margin:3px 0}
details summary{cursor:pointer;color:var(--accent);font-size:13px}
ul.tests{margin:6px 0;padding-left:18px;font-size:12px}
ul.all{list-style:none;padding:0;margin:6px 0 14px;columns:1}
ul.all li{font-size:12px;padding:1px 0}
ul.all li span{display:inline-block;width:16px;font-weight:700}
ul.all li.pass span{color:var(--pass)}ul.all li.fail span{color:var(--fail)}ul.all li.skip span{color:var(--nr)}
footer{margin-top:48px;color:var(--muted);font-size:13px;border-top:1px solid var(--line);padding-top:14px}
@media (max-width:760px){.cols{grid-template-columns:1fr}}
@media print{main{max-width:none;padding:0}nav.toc{display:none}details{display:block}details>summary{display:none}a{color:inherit}h2{break-after:avoid}.scenario{border-left-width:2px}}
`;

const html = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>strokepack — Test and Verification Report</title>
<style>${CSS}</style>
</head>
<body>
<main>
<header class="top">
	<h1>strokepack — Test and Verification Report</h1>
	<div class="sub">Generated ${esc(generated)} from machine-collected run records · ${runs.map((r) => LABEL[r.platform]).join(" and ")}</div>
</header>
<nav class="toc">
	<a href="#summary">1. Summary</a><a href="#method">2. Scope and method</a><a href="#environment">3. Environment</a><a href="#scenarios">4. Scenarios</a><a href="#suites">5. Suites and gates</a><a href="#proofs">6. Formal proofs</a><a href="#limits">7. Limits</a><a href="#exit-codes">A. Exit codes</a><a href="#all-tests">B. Every test</a>
</nav>
${summary()}
${method()}
${environment()}
${scenarios()}
${suites()}
${proofs()}
${limits()}
${exitCodes()}
${appendix()}
<footer>Generated by <code>tools/report/render.ts</code> from <code>reports/results-*.json</code>. strokepack is released under the Apache License 2.0.</footer>
</main>
</body>
</html>
`;

const out = join(ROOT, "reports", "test-report.html");
await Bun.write(out, html);
const verdicts = runs.map(
	(r) =>
		`${LABEL[r.platform]}: ${SCENARIOS.filter((s) => scenarioVerdict(r, s) === "pass").length}/${SCENARIOS.length} scenarios passed`,
);
process.stderr.write(
	`[render] wrote reports/test-report.html (${verdicts.join("; ")})\n`,
);
