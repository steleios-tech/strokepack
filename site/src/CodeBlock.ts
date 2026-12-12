import Prism, { type Grammar } from "prismjs";
import loadLanguages from "prismjs/components/index.js";
import { escapeHtml } from "./Html.ts";
import type { CodeRenderer } from "./Markdown.ts";

/** A language the docs may tag a fence with: its Prism grammar and label. */
interface LanguageInfo {
	prism: string | null;
	label: string;
}

const LANGUAGES: Record<string, LanguageInfo> = {
	bash: { prism: "bash", label: "Bash" },
	sh: { prism: "bash", label: "Shell" },
	shell: { prism: "bash", label: "Shell" },
	powershell: { prism: "powershell", label: "PowerShell" },
	ps1: { prism: "powershell", label: "PowerShell" },
	rust: { prism: "rust", label: "Rust" },
	ts: { prism: "typescript", label: "TypeScript" },
	typescript: { prism: "typescript", label: "TypeScript" },
	js: { prism: "javascript", label: "JavaScript" },
	javascript: { prism: "javascript", label: "JavaScript" },
	json: { prism: "json", label: "JSON" },
	go: { prism: "go", label: "Go" },
	python: { prism: "python", label: "Python" },
	py: { prism: "python", label: "Python" },
	php: { prism: "php", label: "PHP" },
	java: { prism: "java", label: "Java" },
	toml: { prism: "toml", label: "TOML" },
	yaml: { prism: "yaml", label: "YAML" },
	yml: { prism: "yaml", label: "YAML" },
	latex: { prism: "latex", label: "LaTeX" },
	lean: { prism: "lean", label: "Lean 4" },
	text: { prism: null, label: "Text" },
	"": { prism: null, label: "Text" },
};

/** CSS class key for the label colour: the canonical language. */
function langKey(info: LanguageInfo): string {
	return info.prism ?? "text";
}

/**
 * A small Lean 4 grammar (Prism has none). It colours comments, strings,
 * keywords, tactics, core types, numbers and the logical symbols; anything it
 * does not know stays plain text, which is always correct, just less colourful.
 */
const LEAN: Grammar = {
	comment: [
		{ pattern: /\/-[\s\S]*?-\//, greedy: true },
		{ pattern: /--.*/, greedy: true },
	],
	string: { pattern: /"(?:\\.|[^"\\])*"/, greedy: true },
	attribute: /@\[[^\]]*\]/,
	keyword:
		/\b(?:theorem|lemma|def|abbrev|structure|inductive|class|instance|where|deriving|namespace|section|end|open|import|module|public|private|protected|noncomputable|variable|universe|fun|let|have|show|from|by|at|with|match|if|then|else|do|return|for|in|termination_by|decreasing_by|example|set_option|mutual|partial|macro|syntax|calc)\b/,
	builtin:
		/\b(?:simp|simp_all|rw|rwa|omega|exact|intro|intros|cases|rcases|obtain|induction|apply|refine|constructor|rfl|decide|unfold|subst|split|aesop|linarith|norm_num|use|exists|contradiction|trivial|assumption|specialize|generalize|ext|congr|left|right|exfalso|nofun|grind)\b/,
	"class-name":
		/\b(?:Nat|Int|List|Array|Bool|Prop|Type|Option|String|Char|Fin|UInt8|ByteArray|Finset|Set)\b/,
	boolean: /\b(?:true|false|True|False)\b/,
	number: /\b\d+\b/,
	operator: /[∀∃→←↔∧∨¬≤≥≠⟨⟩λ∘×∈∉⊆∑]|:=|=>|<;>|[=<>+*/-]/,
	punctuation: /[()[\]{},.:;|]/,
};

let loaded = false;
function ensureLanguages(): void {
	if (loaded) return;
	const wanted = [
		...new Set(Object.values(LANGUAGES).map((l) => l.prism)),
	].filter((p): p is string => p !== null && p !== "lean");
	loadLanguages(wanted);
	Prism.languages.lean = LEAN;
	loaded = true;
}

/** Thrown for a fence tagged with a language the site doesn't know. */
export class UnknownLanguageError extends Error {
	override readonly name = "UnknownLanguageError";
}

/** Max lines in one block; bigger fences are almost certainly a mistake. */
const MAX_LINES = 2000;

/**
 * Renders fenced code at build time: Prism colours it, then every line gets a
 * number in a gutter (not selectable, not copied) and the block a header with
 * its language. Unknown language tags fail the build rather than silently
 * losing highlighting.
 */
export class PrismCodeRenderer implements CodeRenderer {
	render(code: string, lang: string): string {
		const info = LANGUAGES[lang];
		if (!info) {
			throw new UnknownLanguageError(
				`unknown code language "${lang}" (known: ${Object.keys(LANGUAGES).filter(Boolean).join(", ")})`,
			);
		}
		const lines = code.replace(/\s+$/, "").split("\n");
		if (lines.length > MAX_LINES)
			throw new Error(`code block over ${MAX_LINES} lines`);
		let html: string;
		if (info.prism === null) {
			html = escapeHtml(lines.join("\n"));
		} else {
			ensureLanguages();
			const grammar = Prism.languages[info.prism];
			if (!grammar)
				throw new UnknownLanguageError(`Prism grammar missing: ${info.prism}`);
			html = Prism.highlight(lines.join("\n"), grammar, info.prism);
		}
		const key = langKey(info);
		const body = splitLines(html)
			.map(
				(l, k) =>
					`<span class="line"><span class="ln" aria-hidden="true">${k + 1}</span><span class="lc">${l === "" ? " " : l}</span></span>`,
			)
			// No newline between lines: each line is already a block, and a
			// newline text node inside <pre> would render as a blank line.
			.join("");
		return (
			`<figure class="code" data-lang="${key}">` +
			`<figcaption><span class="code-lang lang-${key}">${escapeHtml(info.label)}</span>` +
			`<button class="copy" type="button" hidden>Copy</button></figcaption>` +
			`<pre class="language-${key}" tabindex="0"><code>${body}</code></pre></figure>`
		);
	}
}

/**
 * Splits highlighted HTML into lines. A token can span lines (block comments,
 * multi-line strings), so spans still open at a newline are closed at the end
 * of that line and reopened at the start of the next: every line is then
 * well-formed HTML on its own.
 */
export function splitLines(html: string): string[] {
	const out: string[] = [];
	const open: string[] = [];
	let cur = "";
	const re = /(<span[^>]*>)|(<\/span>)|(\n)|([^<\n]+)|(<)/g;
	for (let m = re.exec(html); m !== null; m = re.exec(html)) {
		if (m[5]) {
			throw new Error("unexpected markup in highlighted code");
		} else if (m[1]) {
			open.push(m[1]);
			cur += m[1];
		} else if (m[2]) {
			if (open.pop() === undefined)
				throw new Error("unbalanced </span> in highlighted code");
			cur += m[2];
		} else if (m[3]) {
			out.push(cur + "</span>".repeat(open.length));
			cur = open.join("");
		} else if (m[4]) {
			cur += m[4];
		}
	}
	if (open.length > 0) throw new Error("unclosed <span> in highlighted code");
	out.push(cur);
	return out;
}
