import { checkRepoUrl } from "./GithubLink";
import { escapeHtml } from "./Html.ts";

/** The GitHub issue forms the page links to (files in .github/ISSUE_TEMPLATE/). */
export const ISSUE_FORMS = {
	feedback: "feedback.yml",
	finding: "finding.yml",
	idea: "idea.yml",
} as const;

/** A link that opens a new issue with one of the repository's issue forms. */
export function issueFormLink(repo: string, template: string): string {
	if (!/^[a-z0-9][a-z0-9-]{0,40}\.yml$/.test(template))
		throw new Error(`invalid issue form name: ${template}`);
	return `${checkRepoUrl(repo)}/issues/new?template=${template}`;
}

/**
 * The feedback page. Feedback goes to GitHub issues: the site itself runs no
 * service and stores nothing, so the page is plain links and needs no script.
 */
export class FeedbackPage {
	render(links: { privacy: string; security: string; repo: string }): string {
		const e = escapeHtml;
		const out = (template: string) =>
			`href="${e(issueFormLink(links.repo, template))}" target="_blank" rel="noopener noreferrer"`;
		return `<article class="prose prose-page feedback">
<h1>Send feedback</h1>
<p class="lead">strokepack is new, and early feedback shapes what comes next. What would stop you from using it? What is missing? Every message is read by the maintainer.</p>
<p>Feedback is collected as GitHub issues, so you can follow the reply and what happens next. Pick the one that fits:</p>
<ul class="fb-choices">
<li><a class="btn btn-primary" ${out(ISSUE_FORMS.feedback)}>Share early feedback</a><span>First impressions, what you would use strokepack for, and what would stop you.</span></li>
<li><a class="btn" ${out(ISSUE_FORMS.finding)}>Report a problem</a><span>Something behaves wrongly or differently from the docs.</span></li>
<li><a class="btn" ${out(ISSUE_FORMS.idea)}>Suggest a feature or use case</a><span>A feature you need, or a documentation change.</span></li>
</ul>
<p class="note">GitHub issues are public and need a free GitHub account. Please leave out keys, passphrases and anything confidential.</p>
<p class="note"><strong>Found a security problem?</strong> Please do not open a public issue. Report it privately as described in the <a href="${e(links.security)}">vulnerability policy</a>.</p>
<p class="small">strokepack.io itself stores nothing about you: no cookies, no tracking. See the <a href="${e(links.privacy)}">privacy notice</a>.</p>
</article>`;
	}
}
