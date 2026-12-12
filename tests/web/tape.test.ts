import { describe, expect, test } from "bun:test";
import {
	escapeXml,
	glyphLabel,
	MAX_TAPE_GLYPHS,
	renderTape,
} from "../../web/src/tape.ts";

const count = (s: string, re: RegExp) => s.match(re)?.length ?? 0;

describe("escapeXml", () => {
	test("escapes all five XML specials", () => {
		expect(escapeXml(`<a href="x" title='y'>&</a>`)).toBe(
			"&lt;a href=&quot;x&quot; title=&#39;y&#39;&gt;&amp;&lt;/a&gt;",
		);
	});
	test("leaves other text alone", () => {
		expect(escapeXml("भारत 😀")).toBe("भारत 😀");
	});
});

describe("glyphLabel", () => {
	test("shows visible stand-ins for space, tab and other spaces", () => {
		expect(glyphLabel(" ")).toBe("␠");
		expect(glyphLabel("\t")).toBe("⇥");
		expect(glyphLabel(" ")).toBe("·");
	});
	test("puts a dotted circle under a lone combining mark", () => {
		expect(glyphLabel("ं")).toBe("◌ं");
	});
	test("returns ordinary characters unchanged", () => {
		expect(glyphLabel("a")).toBe("a");
	});
});

describe("renderTape", () => {
	test("draws 13 strokes per character", () => {
		const tape = renderTape("dog");
		expect(tape.glyphs).toBe(3);
		expect(count(tape.svg, /<line /g)).toBe(39);
		expect(tape.truncated).toBe(false);
	});

	test("marks leading zero digits as padding", () => {
		// 'd' = 100 = 10201 base 3: 8 padding strokes, 5 inked.
		const svg = renderTape("d").svg;
		expect(count(svg, /class="pad"/g)).toBe(8);
		expect(count(svg, /class="ink"/g)).toBe(5);
	});

	test("labels each glyph with its code point", () => {
		expect(renderTape("भ").svg).toContain("U+092D");
	});

	test("escapes hostile labels so no markup gets through", () => {
		const svg = renderTape(`<script>&"'`).svg;
		expect(svg).not.toContain("<script");
		expect(svg).toContain("&lt;");
		expect(svg).toContain("&amp;");
		expect(svg).toContain("&quot;");
		expect(svg).toContain("&#39;");
	});

	test("skips line breaks and unwritable code points", () => {
		expect(renderTape("a\nb\r").glyphs).toBe(2);
		expect(renderTape("a\u0007b").glyphs).toBe(2);
		expect(renderTape("\uD800").glyphs).toBe(0);
	});

	test("empty text gives an empty, valid svg", () => {
		const tape = renderTape("");
		expect(tape.glyphs).toBe(0);
		expect(tape.width).toBe(1);
		expect(tape.svg.startsWith("<svg")).toBe(true);
	});

	test("truncates at MAX_TAPE_GLYPHS", () => {
		expect(renderTape("x".repeat(MAX_TAPE_GLYPHS)).truncated).toBe(false);
		const tape = renderTape("x".repeat(MAX_TAPE_GLYPHS + 1));
		expect(tape.truncated).toBe(true);
		expect(tape.glyphs).toBe(MAX_TAPE_GLYPHS);
	});
});
