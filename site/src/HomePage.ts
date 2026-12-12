import type { CodeSample, IotIcon, Strength } from "../content/home.ts";
import { checkRepoUrl, GITHUB_MARK } from "./GithubLink";
import { escapeHtml } from "./Html.ts";
import { rel } from "./Layout.ts";
import { LEAN_CREDIT, withLeanMark } from "./LeanMark";
import type { CodeRenderer } from "./Markdown.ts";
import { RUST_LOGO, RUST_LOGO_CREDIT } from "./RustLogo";

export interface HomeContent {
	hero: {
		eyebrow: string;
		title: string;
		lead: string;
		badges: string[];
		primary: { label: string; out: string };
		secondary: { label: string; out: string };
	};
	strengths: Strength[];
	quickstart: CodeSample;
	steps: { title: string; body: string }[];
	iot: { title: string; body: string; icon: IotIcon }[];
	numbers: { value: string; label: string }[];
	useCases: { title: string; body: string }[];
	limits: string[];
}

/** Renders the landing page body from typed content; all text is escaped. */
export class HomePage {
	constructor(private readonly code: CodeRenderer) {}

	render(
		c: HomeContent,
		out: string,
		known: Set<string>,
		repoUrl: string,
	): string {
		const repo = escapeHtml(checkRepoUrl(repoUrl));
		const link = (to: string) => {
			if (!known.has(to))
				throw new Error(`home page links to unknown page ${to}`);
			return escapeHtml(rel(out, to));
		};
		const e = escapeHtml;
		return `<section class="hero">
<div class="hero-grid">
<div class="hero-text">
<p class="hero-badges"><span class="badge badge-rust">${RUST_LOGO}Built in Rust</span>${c.hero.badges
			.map((b) => `<span class="badge">${e(b)}</span>`)
			.join("")}</p>
<p class="eyebrow">${e(c.hero.eyebrow)}</p>
<h1>${e(c.hero.title)}</h1>
<p class="lead">${withLeanMark(c.hero.lead)}</p>
<p class="cta"><a class="btn btn-primary" href="${link(c.hero.primary.out)}">${e(c.hero.primary.label)}</a>
<a class="btn" href="${link(c.hero.secondary.out)}">${e(c.hero.secondary.label)}</a>
<a class="btn btn-gh" href="${repo}" target="_blank" rel="noopener noreferrer">${GITHUB_MARK}GitHub</a></p>
</div>
<figure class="hero-visual">
<div class="sphere-stage" aria-hidden="true"><canvas id="sphere"></canvas></div>
<figcaption>The language sphere, drawn in strokes. Sealed, signed packets travel to drones, chips and cars, and each turns green once its update verifies.</figcaption>
</figure>
</div>
<ul class="iot-points" aria-label="Why it suits IoT">${c.iot
			.map(
				(p) =>
					`<li class="reveal"><span class="iot-icon" aria-hidden="true">${ICONS[p.icon]}</span><strong>${e(p.title)}</strong><span>${e(p.body)}</span></li>`,
			)
			.join("")}</ul>
<div class="stroke-stream" aria-hidden="true"><span>${STROKE_STREAM}</span><span>${STROKE_STREAM}</span></div>
</section>
<section class="numbers" aria-label="At a glance">${c.numbers
			.map(
				(n) =>
					`<div class="number"><span class="value">${e(n.value)}</span><span class="label">${e(n.label)}</span></div>`,
			)
			.join("")}</section>
<section class="band">
<h2>Strengths</h2>
<p class="section-lead">What strokepack does well, and the evidence behind each claim.</p>
<div class="cards">${c.strengths
			.map(
				(s) => `<a class="card" href="${link(s.link)}">
<h3>${e(s.title)}</h3>
<p>${e(s.body)}</p>
<p class="evidence"><span class="evidence-tag">Evidence</span> ${e(s.evidence)}</p>
</a>`,
			)
			.join("")}</div>
</section>
<section class="band band-alt">
<h2>How it works</h2>
<ol class="steps">${c.steps.map((s) => `<li><h3>${e(s.title)}</h3><p>${e(s.body)}</p></li>`).join("")}</ol>
<h3 class="code-title">${e(c.quickstart.title)}</h3>
${this.code.render(c.quickstart.code, c.quickstart.lang)}
</section>
<section class="band">
<h2>Where it fits</h2>
<p class="section-lead">From firmware to models to offline archives. <a href="${link("use-cases.html")}">See all use cases</a>.</p>
<div class="cards cards-small">${c.useCases
			.map(
				(u) =>
					`<div class="card card-plain"><h3>${e(u.title)}</h3><p>${e(u.body)}</p></div>`,
			)
			.join("")}</div>
</section>
<section class="band limits">
<h2>Honest limits</h2>
<p class="section-lead">What strokepack does not do, so you can plan around it. Details in the <a href="${link("docs/security.html")}">security model</a> and the <a href="${link("compare.html")}">comparison</a>.</p>
<ul class="limit-list">${c.limits.map((l) => `<li>${e(l)}</li>`).join("")}</ul>
</section>
<section class="band band-alt closing">
<h2>Read the proofs. Run the tests. Then trust it.</h2>
<p class="cta"><a class="btn btn-primary" href="${link("docs/getting-started.html")}">Get started</a>
<a class="btn" href="${link("docs/security.html")}">Security model</a>
<a class="btn btn-gh" href="${repo}" target="_blank" rel="noopener noreferrer">${GITHUB_MARK}View on GitHub</a></p>
<p class="creator">Created by <a href="${link("about.html")}">Stephen Williams</a>, founder of STELEIOS Technologies.</p>
<p class="credits">${e(RUST_LOGO_CREDIT)} ${e(LEAN_CREDIT)}</p>
</section>`;
	}
}

const svg = (body: string) =>
	`<svg viewBox="0 0 24 24" width="24" height="24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">${body}</svg>`;

/** Line icons for the IoT points, drawn here (no icon font, no third-party set). */
const ICONS: Record<IotIcon, string> = {
	signal: svg('<path d="M5 19v-2M10 19v-5M15 19v-9M20 19V5"/>'),
	offline: svg(
		'<path d="M3 3l18 18"/><path d="M8.5 16.4a5 5 0 0 1 6.2-.6"/><path d="M5 12.6a10 10 0 0 1 4.2-2.4"/><path d="M19 12.6a10 10 0 0 0-3.4-2.2"/><path d="M12 20h.01"/>',
	),
	shield: svg(
		'<path d="M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z"/><path d="M9 12l2 2 4-4"/>',
	),
	clock: svg('<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>'),
};

/** "strokepack signed encrypted verified" in base-3 strokes, 6 per byte. */
const STROKE_STREAM = (() => {
	const glyph = ["\\", "|", "/"];
	const words: string[] = [];
	for (const byte of new TextEncoder().encode(
		"strokepack signed encrypted verified ",
	)) {
		let n = byte;
		let w = "";
		for (let k = 0; k < 6; k++) {
			w = (glyph[n % 3] ?? "|") + w;
			n = Math.floor(n / 3);
		}
		words.push(w);
	}
	return escapeHtml(words.join(" "));
})();
