import {
	TOPICS,
	type Topic,
} from "../../server/src/repos/FeedbackRepository.ts";
import { LIMITS } from "../../server/src/services/validation.ts";
import { escapeHtml } from "./Html.ts";

/** Labels for the topics the server accepts; the build fails if one is missing. */
export const TOPIC_LABELS: Record<Topic, string> = {
	evaluating: "I'm evaluating strokepack",
	using: "I'm using strokepack",
	bug: "Something doesn't work",
	feature: "A feature I need",
	docs: "The documentation",
	other: "Something else",
};

/**
 * The feedback form. It posts with JavaScript (fetch, JSON) to /api/feedback
 * on the same origin; the page's CSP allows exactly that and nothing else.
 * Limits mirror the server's, which checks them again.
 */
export class FeedbackPage {
	render(links: { privacy: string; security: string; issues: string }): string {
		for (const t of TOPICS)
			if (!TOPIC_LABELS[t]) throw new Error(`no label for topic ${t}`);
		const e = escapeHtml;
		const options = TOPICS.map(
			(t) => `<option value="${e(t)}">${e(TOPIC_LABELS[t])}</option>`,
		).join("");
		return `<article class="prose prose-page feedback">
<h1>Send feedback</h1>
<p class="lead">strokepack is new, and early feedback shapes what comes next. What would stop you from using it? What is missing? Every message is read by the maintainer.</p>
<p class="note"><strong>Found a security problem?</strong> Please do not post it here. Report it privately as described in the <a href="${e(links.security)}">vulnerability policy</a>.</p>
<form id="feedback-form" class="fb-form" novalidate>
<label for="fb-topic">What is it about?</label>
<select id="fb-topic" name="topic" required>${options}</select>
<label for="fb-usecase">What would you use strokepack for? <span class="opt">(optional)</span></label>
<input id="fb-usecase" name="useCase" type="text" maxlength="${LIMITS.useCase}" autocomplete="off" placeholder="For example: firmware for a drone fleet">
<label for="fb-message">Your feedback</label>
<textarea id="fb-message" name="message" required minlength="${LIMITS.message[0]}" maxlength="${LIMITS.message[1]}" rows="8"></textarea>
<p class="hint"><span id="fb-count">0</span> / ${LIMITS.message[1]} characters, at least ${LIMITS.message[0]}.</p>
<label for="fb-name">Name <span class="opt">(optional)</span></label>
<input id="fb-name" name="name" type="text" maxlength="${LIMITS.name}" autocomplete="name">
<label for="fb-email">Email <span class="opt">(optional, only if you want a reply)</span></label>
<input id="fb-email" name="email" type="email" maxlength="${LIMITS.email}" autocomplete="email">
<label class="check"><input id="fb-contact" name="contactOk" type="checkbox"> You may email me about this feedback.</label>
<div class="hp" aria-hidden="true"><label for="fb-website">Leave this empty</label><input id="fb-website" name="website" type="text" tabindex="-1" autocomplete="off"></div>
<button class="btn btn-primary" type="submit">Send feedback</button>
<p id="fb-status" class="fb-status" role="status" aria-live="polite"></p>
<p id="fb-fallback" class="note" hidden>You can also <a href="${e(links.issues)}" target="_blank" rel="noopener noreferrer">open an issue on GitHub</a> instead. Your text is still in the form, so you can copy it across.</p>
</form>
<noscript><p class="note">Sending feedback needs JavaScript. You can also <a href="${e(links.issues)}" rel="noopener noreferrer">open an issue on GitHub</a>.</p></noscript>
<p class="small">What is stored and for how long is explained in the <a href="${e(links.privacy)}">privacy notice</a>. No cookies are used.</p>
</article>`;
	}
}
