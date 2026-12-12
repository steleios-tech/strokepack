import { escapeHtml } from "./Html";

/**
 * The stylized Lean name, exactly as lean-lang.org serves it (one stroked path,
 * Lean blue #386EE0). The Lean name and logos are trademarks of Lean Focused
 * Research Organization, LLC (https://lean-lang.org/trademark-policy/). The
 * policy allows stating that software contains Lean code, with the logo in the
 * form provided and a TM symbol, and without implying endorsement.
 */
const PATH =
	"M206.333 5.67949H105.667M206.333 5.67949L243.25 84.5M206.333 5.67949V84.5M243.25 84.5H317.549M243.25 84.5L279.667 163.321L280.889 163.318L317.549 84.5M206.333 84.5V163.321H5V5M206.333 84.5H105.667M317.549 84.5L353 5.67949M353 5.67949V164M353 5.67949H353.667L480.333 163.454H481V5";

if (!/^[MLHVZmlhvz0-9. ]+$/.test(PATH))
	throw new Error("Lean mark path is not plain path data");

const MARK = `<svg class="lean-mark" viewBox="0 0 486 169" width="44" height="15" aria-hidden="true" focusable="false"><path d="${PATH}" fill="none" stroke="#386EE0" stroke-width="12" stroke-linecap="round" stroke-linejoin="round"/></svg>`;

/** Where hero text says {{lean}}, the bold Lean 4 name with its logo and TM goes. */
export const LEAN_TOKEN = "{{lean}}";

/** Escapes text, then puts the Lean mark where the token was (at most once). */
export function withLeanMark(text: string): string {
	const parts = text.split(LEAN_TOKEN);
	if (parts.length > 2) throw new Error("the Lean token may appear only once");
	const escaped = parts.map(escapeHtml);
	return escaped.join(
		`<strong class="lean-name">${MARK}<span class="tm">™</span> Lean 4</strong>`,
	);
}

export const LEAN_CREDIT =
	"Lean and the Lean logo are trademarks of Lean Focused Research Organization, LLC; strokepack is not affiliated with or endorsed by Lean FRO.";
