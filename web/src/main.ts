import { ValidationError } from "../../src/domain/validation.ts";
import { CipherPanel } from "./cipherPanel.ts";
import {
	type CharRow,
	MAX_ROWS,
	StrokeConverter,
	type WordRow,
} from "./converter.ts";
import { SphereModel } from "./sphere.ts";
import { SphereView } from "./sphereView.ts";
import { MAX_TAPE_GLYPHS, renderTape } from "./tape.ts";

const STORAGE_KEY = "stroke-converter:text";
const DEBOUNCE_MS = 160;
const BENCH_MS = 20;

const EXAMPLES: Readonly<Record<string, string>> = {
	english: "I have a pet dog.",
	hindi: "मैं भारत में रहता हूँ",
	mixed: "I live in भारत",
	maths: "x² + y² = r²",
	emoji: "I ❤️ 🍕 👨‍👩‍👧 🇮🇳",
	japanese: "日本語のテキスト",
	russian: "Я живу в России",
	chinese: "我住在印度",
	italian: "Vivo in India",
	thai: "ฉันอาศัยอยู่ในอินเดีย",
	arabic: "أنا أعيش في الهند",
	urdu: "میں بھارت میں رہتا ہوں",
	amharic: "እኔ በህንድ እኖራለሁ",
	swahili: "Ninaishi India",
};

function byId<T extends HTMLElement>(id: string): T {
	const el = document.getElementById(id);
	if (!el) throw new Error(`missing #${id}`);
	return el as T;
}

function formatMicros(us: number): string {
	if (us < 1) return `${(us * 1000).toFixed(0)} ns`;
	if (us < 1000) return `${us.toFixed(2)} µs`;
	return `${(us / 1000).toFixed(2)} ms`;
}

function cell(text: string, className = ""): HTMLTableCellElement {
	const td = document.createElement("td");
	td.textContent = text;
	if (className) td.className = className;
	return td;
}

/** Wires the page to StrokeConverter. All user text goes in via textContent. */
class ConverterPage {
	private readonly converter = new StrokeConverter();
	private readonly text = byId<HTMLTextAreaElement>("text");
	private readonly strokes = byId<HTMLTextAreaElement>("strokes");
	private readonly error = byId<HTMLParagraphElement>("error");
	private readonly tape = byId<HTMLDivElement>("tape");
	private readonly tapeNote = byId<HTMLParagraphElement>("tape-note");
	private readonly wordRows = byId<HTMLTableSectionElement>("word-rows");
	private readonly charRows = byId<HTMLTableSectionElement>("char-rows");
	private readonly charNote = byId<HTMLParagraphElement>("char-note");
	private readonly latin = byId<HTMLSelectElement>("latin-language");
	private readonly model = new SphereModel();
	private readonly sphere = new SphereView(this.model, this.latin);
	private timer: ReturnType<typeof setTimeout> | undefined;

	start(): void {
		for (const plane of this.model.latinLanguages()) {
			const option = document.createElement("option");
			option.value = plane.code;
			option.textContent = plane.name;
			this.latin.append(option);
		}
		this.latin.addEventListener("change", () => this.fromText());
		this.sphere.start();
		this.text.addEventListener("input", () =>
			this.later(() => this.fromText()),
		);
		this.strokes.addEventListener("input", () =>
			this.later(() => this.fromStrokes()),
		);
		byId("to-strokes").addEventListener("click", () => this.fromText());
		byId("to-text").addEventListener("click", () => this.fromStrokes());
		byId("clear").addEventListener("click", () => this.set(""));
		byId("copy-text").addEventListener("click", (e) =>
			this.copy(this.text.value, e.currentTarget as HTMLButtonElement),
		);
		byId("copy-strokes").addEventListener("click", (e) =>
			this.copy(this.strokes.value, e.currentTarget as HTMLButtonElement),
		);
		for (const button of document.querySelectorAll<HTMLButtonElement>(
			"[data-example]",
		)) {
			button.addEventListener("click", () => {
				const example = EXAMPLES[button.dataset.example ?? ""];
				const latin = button.dataset.latin;
				// Only accept a language the picker actually offers.
				if (latin && [...this.latin.options].some((o) => o.value === latin)) {
					this.latin.value = latin;
				}
				if (example !== undefined) this.set(example);
			});
		}
		this.set(this.load() ?? EXAMPLES.english ?? "");
	}

	private set(text: string): void {
		this.text.value = text;
		this.fromText();
	}

	private later(fn: () => void): void {
		clearTimeout(this.timer);
		this.timer = setTimeout(fn, DEBOUNCE_MS);
	}

	private fromText(): void {
		this.guard(() => {
			this.strokes.value = this.converter.writeText(this.text.value);
			this.analyse();
		});
	}

	private fromStrokes(): void {
		this.guard(() => {
			this.text.value = this.converter.readStrokes(this.strokes.value);
			this.analyse();
		});
	}

	private guard(fn: () => void): void {
		try {
			fn();
			this.error.textContent = "";
			this.error.hidden = true;
		} catch (error) {
			if (!(error instanceof ValidationError)) throw error;
			this.error.textContent = error.message;
			this.error.hidden = false;
		}
	}

	private analyse(): void {
		const text = this.text.value;
		const script = this.strokes.value;
		this.save(text);

		const glyphs = script.split(/\s+/).filter((g) => g.length > 0).length;
		const write =
			text.length > 0
				? this.converter.benchmark(
						() => this.converter.writeText(text),
						BENCH_MS,
					)
				: 0;
		const read =
			glyphs > 0
				? this.converter.benchmark(
						() => this.converter.readStrokes(script),
						BENCH_MS,
					)
				: 0;
		byId("stat-chars").textContent = glyphs.toLocaleString();
		byId("stat-strokes").textContent = (glyphs * 13).toLocaleString();
		byId("stat-write").textContent = formatMicros(write);
		byId("stat-read").textContent = formatMicros(read);
		const planes = this.model.planesUsed(text, this.latin.value);
		// One plane per line, in order of first use, with its character count.
		byId("stat-planes").replaceChildren(
			...(planes.length === 0
				? [document.createTextNode("–")]
				: planes.map((p) => {
						const li = document.createElement("li");
						li.className = "flex justify-between gap-3";
						const name = document.createElement("span");
						name.textContent = p.plane.name;
						const count = document.createElement("span");
						count.className = "font-mono font-normal text-mute";
						count.textContent = String(p.characters);
						li.append(name, count);
						return li;
					})),
		);
		this.sphere.setText(text);

		const tape = renderTape(text);
		this.tape.innerHTML = tape.svg; // labels escaped in renderTape
		this.tapeNote.textContent = tape.truncated
			? `Tape shows the first ${MAX_TAPE_GLYPHS} characters.`
			: "";

		this.renderWords(this.converter.words(text));
		this.renderChars(this.converter.characters(text));
	}

	private renderWords(rows: WordRow[]): void {
		this.wordRows.replaceChildren(
			...rows.map((r) => {
				const tr = document.createElement("tr");
				tr.append(
					cell(r.word, "font-medium"),
					cell(String(r.characters), "num"),
					cell(String(r.strokes), "num"),
					cell(formatMicros(r.writeMicros), "num"),
					cell(
						this.model
							.planesUsed(r.word, this.latin.value, this.text.value)
							.map((p) => p.plane.name)
							.join(", "),
					),
					cell(
						r.readsBack ? "✓ same" : "✗ differs",
						r.readsBack ? "ok" : "bad",
					),
				);
				return tr;
			}),
		);
	}

	private renderChars(rows: CharRow[]): void {
		const resolver = this.model.resolver(this.latin.value, this.text.value);
		this.charRows.replaceChildren(
			...rows.map((r) => {
				const tr = document.createElement("tr");
				tr.append(
					cell(r.char === " " ? "␠" : r.char, "text-lg"),
					cell(r.codePoint, "mono"),
					cell(r.ternary, "mono"),
					cell(r.strokes, "mono strokes"),
					cell(resolver.planeFor(r.char.codePointAt(0) ?? -1).name),
					cell(
						(() => {
							const c = this.model.lattice.toCell(r.char.codePointAt(0) ?? 0);
							return `(${c.x}, ${c.y}, ${c.z})`;
						})(),
						"mono",
					),
				);
				return tr;
			}),
		);
		this.charNote.textContent =
			rows.length >= MAX_ROWS ? `First ${MAX_ROWS} characters shown.` : "";
	}

	private async copy(value: string, button: HTMLButtonElement): Promise<void> {
		const label = button.textContent;
		try {
			await navigator.clipboard.writeText(value);
			button.textContent = "Copied";
		} catch {
			button.textContent = "Select and copy";
		}
		setTimeout(() => {
			button.textContent = label;
		}, 1200);
	}

	private load(): string | null {
		try {
			return localStorage.getItem(STORAGE_KEY);
		} catch {
			return null;
		}
	}

	private save(text: string): void {
		try {
			localStorage.setItem(STORAGE_KEY, text);
		} catch {
			// Storage can be blocked (sandboxed frame): the page still works.
		}
	}
}

new ConverterPage().start();
new CipherPanel().start();
