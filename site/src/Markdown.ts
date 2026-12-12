import { escapeHtml, isExternal, safeUrl, slugify } from "./Html.ts";

/** Turns a fenced code block into HTML (syntax colouring, line numbers). */
export interface CodeRenderer {
	render(code: string, lang: string): string;
}

/** Maps a link target as written in Markdown to its href on the site. */
export interface LinkResolver {
	/**
	 * Returns the href to emit; null renders the label as plain text (a file
	 * that is not a page). Throws for a link that is simply broken.
	 */
	resolve(href: string): string | null;
}

export interface Heading {
	level: number;
	text: string;
	id: string;
}

export interface RenderedDoc {
	title: string;
	summary: string;
	html: string;
	headings: Heading[];
}

/** A Markdown file the renderer refuses; carries the 1-based line. */
export class MarkdownError extends Error {
	override readonly name = "MarkdownError";
	constructor(
		message: string,
		readonly line: number,
	) {
		super(`line ${line}: ${message}`);
	}
}

const FENCE = /^(`{3,}|~{3,})\s*([A-Za-z0-9_+-]*)\s*$/;
const HEADING = /^(#{1,6})\s+(.*?)\s*#*\s*$/;
const RULE = /^(?:-{3,}|\*{3,}|_{3,})\s*$/;
const LIST_ITEM = /^( *)([-*+]|\d{1,9}[.)])\s+(.*)$/;
const TABLE_SEPARATOR = /^\|?\s*:?-+:?\s*(?:\|\s*:?-+:?\s*)*\|?\s*$/;
/** Placeholders are NUL-delimited; NUL is refused in sources, so they can't collide. */
// biome-ignore lint/suspicious/noControlCharactersInRegex: NUL delimits placeholders on purpose; sources containing NUL are refused.
const PLACEHOLDER = /\u0000(\d+)\u0000/g;
const MAX_DEPTH = 8;

/**
 * A strict renderer for the Markdown subset the docs use: headings,
 * paragraphs, lists (nested), tables, block quotes, rules, fenced code,
 * inline code, emphasis and links. Raw HTML is never passed through: it is
 * escaped like any other text. Unterminated fences are errors, not guesses.
 */
export class MarkdownRenderer {
	private headings: Heading[] = [];
	private ids = new Map<string, number>();
	private firstParagraph = "";

	constructor(
		private readonly code: CodeRenderer,
		private readonly links: LinkResolver,
	) {}

	render(source: string): RenderedDoc {
		if (typeof source !== "string") throw new MarkdownError("not text", 1);
		if (source.includes("\u0000")) {
			const line = source.slice(0, source.indexOf("\u0000")).split("\n").length;
			throw new MarkdownError("NUL character", line);
		}
		this.headings = [];
		this.ids = new Map();
		this.firstParagraph = "";
		const lines = source.replace(/\r\n?/g, "\n").split("\n");
		const html = this.blocks(lines, 0, 0);
		const h1 = this.headings.find((h) => h.level === 1);
		return {
			title: h1?.text ?? "",
			summary: this.firstParagraph,
			html,
			headings: this.headings,
		};
	}

	// ---- blocks -------------------------------------------------------------

	private blocks(lines: string[], offset: number, depth: number): string {
		if (depth > MAX_DEPTH)
			throw new MarkdownError("nesting too deep", offset + 1);
		const out: string[] = [];
		let i = 0;
		while (i < lines.length) {
			const line = lines[i] ?? "";
			const at = offset + i + 1;
			if (line.trim() === "") {
				i++;
				continue;
			}
			const fence = FENCE.exec(line);
			if (fence) {
				const marker = fence[1] ?? "```";
				const body: string[] = [];
				let j = i + 1;
				for (; j < lines.length; j++) {
					const l = lines[j] ?? "";
					if (
						l.trimEnd().startsWith(marker[0] ?? "`") &&
						l.trim().length >= marker.length &&
						/^(`+|~+)$/.test(l.trim())
					)
						break;
					body.push(l);
				}
				if (j >= lines.length)
					throw new MarkdownError("unterminated code fence", at);
				out.push(
					this.code.render(body.join("\n"), (fence[2] ?? "").toLowerCase()),
				);
				i = j + 1;
				continue;
			}
			const heading = HEADING.exec(line);
			if (heading) {
				out.push(this.heading((heading[1] ?? "#").length, heading[2] ?? ""));
				i++;
				continue;
			}
			if (RULE.test(line)) {
				out.push("<hr>");
				i++;
				continue;
			}
			if (
				line.trimStart().startsWith("|") &&
				TABLE_SEPARATOR.test(lines[i + 1] ?? "")
			) {
				let j = i + 2;
				while (j < lines.length && (lines[j] ?? "").trimStart().startsWith("|"))
					j++;
				out.push(this.table(lines.slice(i, j), at));
				i = j;
				continue;
			}
			if (/^ {0,3}>/.test(line)) {
				let j = i;
				const inner: string[] = [];
				while (j < lines.length && /^ {0,3}>/.test(lines[j] ?? "")) {
					inner.push((lines[j] ?? "").replace(/^ {0,3}> ?/, ""));
					j++;
				}
				out.push(
					`<blockquote>${this.blocks(inner, offset + i, depth + 1)}</blockquote>`,
				);
				i = j;
				continue;
			}
			if (LIST_ITEM.test(line)) {
				const end = this.listEnd(lines, i);
				out.push(this.list(lines.slice(i, end), offset + i, depth));
				i = end;
				continue;
			}
			let j = i;
			const para: string[] = [];
			while (
				j < lines.length &&
				(lines[j] ?? "").trim() !== "" &&
				(j === i || !this.startsBlock(lines, j))
			) {
				para.push((lines[j] ?? "").trim());
				j++;
			}
			const text = para.join(" ");
			const inline = this.inline(text);
			if (this.firstParagraph === "")
				this.firstParagraph = plainText(inline).slice(0, 240);
			out.push(`<p>${inline}</p>`);
			i = j;
		}
		return out.join("\n");
	}

	private startsBlock(lines: string[], j: number): boolean {
		const l = lines[j] ?? "";
		return (
			FENCE.test(l) ||
			HEADING.test(l) ||
			RULE.test(l) ||
			/^ {0,3}>/.test(l) ||
			(LIST_ITEM.test(l) && !/^ /.test(l)) ||
			(l.trimStart().startsWith("|") &&
				TABLE_SEPARATOR.test(lines[j + 1] ?? ""))
		);
	}

	/** A list runs over items, indented continuations and blank lines between them. */
	private listEnd(lines: string[], start: number): number {
		let j = start + 1;
		while (j < lines.length) {
			const l = lines[j] ?? "";
			if (l.trim() === "") {
				const next = lines[j + 1] ?? "";
				if (
					next.trim() !== "" &&
					(/^ {2,}\S/.test(next) || LIST_ITEM.test(next))
				) {
					j++;
					continue;
				}
				break;
			}
			if (/^ {2,}\S/.test(l) || LIST_ITEM.test(l)) {
				j++;
				continue;
			}
			break;
		}
		return j;
	}

	private list(lines: string[], offset: number, depth: number): string {
		const first = LIST_ITEM.exec(lines[0] ?? "");
		const ordered = /\d/.test(first?.[2] ?? "");
		const items: { body: string[]; at: number }[] = [];
		for (let k = 0; k < lines.length; k++) {
			const l = lines[k] ?? "";
			const m = LIST_ITEM.exec(l);
			if (m && (m[1] ?? "").length === 0) {
				items.push({ body: [m[3] ?? ""], at: offset + k });
			} else {
				const item = items.at(-1);
				if (!item)
					throw new MarkdownError(
						"list continuation without an item",
						offset + k + 1,
					);
				item.body.push(l.replace(/^ {1,4}/, ""));
			}
		}
		const tag = ordered ? "ol" : "ul";
		const startNum = ordered ? Number.parseInt(first?.[2] ?? "1", 10) : 1;
		const startAttr = ordered && startNum !== 1 ? ` start="${startNum}"` : "";
		const rendered = items.map(({ body, at }) => {
			const tight = body.every(
				(b, idx) =>
					idx === 0 ||
					(b.trim() !== "" &&
						!this.startsBlock(body, idx) &&
						!LIST_ITEM.test(b)),
			);
			if (tight)
				return `<li>${this.inline(body.map((b) => b.trim()).join(" "))}</li>`;
			// The first line is the item's own text; the rest is nested blocks.
			const [head, ...rest] = body;
			const lead = this.inline((head ?? "").trim());
			const restStart = rest.findIndex(
				(r) =>
					r.trim() === "" ||
					this.startsBlock(rest, rest.indexOf(r)) ||
					LIST_ITEM.test(r),
			);
			const leadExtra = restStart === -1 ? rest : rest.slice(0, restStart);
			const blocksPart = restStart === -1 ? [] : rest.slice(restStart);
			const leadHtml = [
				lead,
				...leadExtra.map((x) => this.inline(x.trim())),
			].join(" ");
			return `<li>${leadHtml}${this.blocks(blocksPart, at + 1, depth + 1)}</li>`;
		});
		return `<${tag}${startAttr}>${rendered.join("")}</${tag}>`;
	}

	private heading(level: number, raw: string): string {
		const html = this.inline(raw);
		const text = plainText(html);
		let id = slugify(text);
		const seen = this.ids.get(id) ?? 0;
		this.ids.set(id, seen + 1);
		if (seen > 0) id = `${id}-${seen + 1}`;
		this.headings.push({ level, text, id });
		const anchor =
			level >= 2 && level <= 4
				? ` <a class="anchor" href="#${id}" aria-label="Link to this section">#</a>`
				: "";
		return `<h${level} id="${id}">${html}${anchor}</h${level}>`;
	}

	private table(rows: string[], at: number): string {
		const header = splitRow(rows[0] ?? "");
		const aligns = splitRow(rows[1] ?? "").map((c) => {
			const t = c.trim();
			if (t.startsWith(":") && t.endsWith(":")) return "center";
			if (t.endsWith(":")) return "right";
			return "";
		});
		if (aligns.length !== header.length) {
			throw new MarkdownError(
				"table separator does not match the header",
				at + 1,
			);
		}
		const cell = (tag: string, c: string, k: number) => {
			const a = aligns[k] ? ` class="al-${aligns[k]}"` : "";
			return `<${tag}${a}>${this.inline(c.trim())}</${tag}>`;
		};
		const head = `<tr>${header.map((c, k) => cell("th", c, k)).join("")}</tr>`;
		const body = rows
			.slice(2)
			.map((r) => {
				const cells = splitRow(r);
				while (cells.length < header.length) cells.push("");
				return `<tr>${cells
					.slice(0, header.length)
					.map((c, k) => cell("td", c, k))
					.join("")}</tr>`;
			})
			.join("");
		return `<div class="table-wrap"><table><thead>${head}</thead><tbody>${body}</tbody></table></div>`;
	}

	// ---- inline -------------------------------------------------------------

	private inline(text: string): string {
		const held: string[] = [];
		const hold = (html: string) => `\u0000${held.push(html) - 1}\u0000`;

		// 1. Code spans: their content is literal.
		let s = text.replace(
			/(`+)([^`]|[^`][\s\S]*?[^`])\1(?!`)/g,
			(_m, _t, body: string) => {
				const inner =
					body.length > 1 && body.startsWith(" ") && body.endsWith(" ")
						? body.slice(1, -1)
						: body;
				return hold(`<code>${escapeHtml(inner)}</code>`);
			},
		);
		// 2. Backslash escapes of punctuation.
		s = s.replace(/\\([\\`*_[\]()#|>!-])/g, (_m, c: string) =>
			hold(escapeHtml(c)),
		);
		// 3. Autolinks <https://…>.
		s = s.replace(/<(https?:\/\/[^\s<>]+)>/g, (_m, url: string) =>
			hold(this.anchor(escapeHtml(url), url)),
		);
		// 4. Links [text](url "title").
		s = s.replace(
			/\[([^\]]+)\]\(([^()\s]+)(?:\s+"[^"]*")?\)/g,
			(_m, label: string, url: string) =>
				hold(this.anchor(this.inlineNoLinks(label, held), url)),
		);
		// 5. Everything left is text.
		s = escapeHtml(s);
		s = emphasis(s);
		return restore(s, held);
	}

	/** Link text: emphasis and held code, but no nested links. */
	private inlineNoLinks(label: string, held: string[]): string {
		return restore(emphasis(escapeHtml(label)), held);
	}

	private anchor(labelHtml: string, url: string): string {
		const safe = safeUrl(url);
		if (safe === null) return labelHtml;
		if (isExternal(safe)) {
			return `<a href="${escapeHtml(safe)}" rel="noopener noreferrer">${labelHtml}</a>`;
		}
		const href = this.links.resolve(safe);
		if (href === null) return labelHtml;
		return `<a href="${escapeHtml(href)}">${labelHtml}</a>`;
	}
}

function emphasis(escaped: string): string {
	return escaped
		.replace(/\*\*(?=\S)([\s\S]*?\S)\*\*/g, "<strong>$1</strong>")
		.replace(
			/(^|[^\w*])\*(?=[^\s*])([^*]*?[^\s*])\*(?![\w*])/g,
			"$1<em>$2</em>",
		)
		.replace(/(^|[^\w])_(?=\S)([^_]*?\S)_(?!\w)/g, "$1<em>$2</em>");
}

function restore(s: string, held: string[]): string {
	let out = s;
	for (let pass = 0; pass < 4 && out.includes("\u0000"); pass++) {
		out = out.replace(PLACEHOLDER, (_m, n: string) => held[Number(n)] ?? "");
	}
	return out;
}

/** Splits a table row on pipes that are not escaped and not inside code. */
function splitRow(row: string): string[] {
	let r = row.trim();
	if (r.startsWith("|")) r = r.slice(1);
	if (r.endsWith("|") && !r.endsWith("\\|")) r = r.slice(0, -1);
	const cells: string[] = [];
	let cur = "";
	let tick = 0;
	for (let k = 0; k < r.length; k++) {
		const c = r[k] ?? "";
		// GFM: an escaped pipe is a literal "|" in the cell, even inside a code span.
		if (c === "\\" && r[k + 1] === "|") {
			cur += "|";
			k++;
			continue;
		}
		if (c === "`") {
			let n = 1;
			while (r[k + n] === "`") n++;
			if (tick === 0) tick = n;
			else if (tick === n) tick = 0;
			cur += "`".repeat(n);
			k += n - 1;
			continue;
		}
		if (c === "|" && tick === 0) {
			cells.push(cur);
			cur = "";
			continue;
		}
		cur += c;
	}
	cells.push(cur);
	return cells;
}

const ENTITIES: Record<string, string> = {
	"&amp;": "&",
	"&lt;": "<",
	"&gt;": ">",
	"&quot;": '"',
	"&#39;": "'",
};

/** Text content of rendered inline HTML (for titles, ids, descriptions). */
export function plainText(html: string): string {
	return html
		.replace(/<[^>]*>/g, "")
		.replace(/&(?:amp|lt|gt|quot|#39);/g, (e) => ENTITIES[e] ?? e)
		.replace(/\s+/g, " ")
		.trim();
}
