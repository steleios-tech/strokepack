import { describe, expect, test } from "bun:test";
import { LEAN_CREDIT, LEAN_TOKEN, withLeanMark } from "../../site/src/LeanMark";

describe("withLeanMark", () => {
	test("puts the bold Lean 4 name, logo and TM symbol where the token is", () => {
		const html = withLeanMark(`proved in the ${LEAN_TOKEN} proof assistant.`);
		expect(
			html.startsWith('proved in the <strong class="lean-name"><svg'),
		).toBe(true);
		expect(html).toContain('stroke="#386EE0"');
		expect(html).toContain("™</span> Lean 4</strong> proof assistant.");
	});

	test("escapes the text around the token", () => {
		const html = withLeanMark(`<b>&${LEAN_TOKEN}"x"`);
		expect(html.startsWith("&lt;b&gt;&amp;<strong")).toBe(true);
		expect(html.endsWith("&quot;x&quot;")).toBe(true);
	});

	test("text without the token is only escaped", () => {
		expect(withLeanMark("a < b")).toBe("a &lt; b");
		expect(withLeanMark("")).toBe("");
	});

	test("a second token is refused", () => {
		expect(() => withLeanMark(`${LEAN_TOKEN} and ${LEAN_TOKEN}`)).toThrow(
			"only once",
		);
	});

	test("the credit names the trademark owner and disclaims endorsement", () => {
		expect(LEAN_CREDIT).toContain("Lean Focused Research Organization");
		expect(LEAN_CREDIT).toContain("not affiliated with or endorsed");
	});
});
