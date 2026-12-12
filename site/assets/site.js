// Progressive enhancement only: pages work fully without this file.
//  - copy buttons on code blocks (copy the code, never the line numbers)
//  - sections fade in as they scroll into view
//  - the numbers on the home page count up once
//  - the feedback form posts to /api/feedback
//  - anonymous visit and click counts (see privacy.html)
// Nothing moves for people who ask for reduced motion.

const reduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;

function copyButtons() {
	if (!navigator.clipboard) return;
	for (const fig of document.querySelectorAll("figure.code")) {
		const button = fig.querySelector("button.copy");
		if (!button) continue;
		button.hidden = false;
		button.addEventListener("click", async () => {
			const text = [...fig.querySelectorAll(".lc")]
				.map((l) => l.textContent.replace(/ $/, ""))
				.join("\n")
				.replace(/^ $/gm, "");
			try {
				await navigator.clipboard.writeText(text);
				button.textContent = "Copied";
			} catch {
				button.textContent = "Copy failed";
			}
			setTimeout(() => {
				button.textContent = "Copy";
			}, 1600);
		});
	}
}

function reveals() {
	if (reduced || !("IntersectionObserver" in window)) return;
	const groups = [
		".iot-points > li",
		".numbers .number",
		".cards > .card",
		".steps > li",
		".limit-list > li",
		".band h2",
		"figure.code",
	];
	const items = [];
	for (const sel of groups) {
		document.querySelectorAll(sel).forEach((el, i) => {
			el.classList.add("reveal");
			el.style.setProperty("--reveal-delay", `${Math.min(i, 8) * 70}ms`);
			items.push(el);
		});
	}
	document.documentElement.classList.add("motion");
	const io = new IntersectionObserver(
		(entries) => {
			for (const e of entries) {
				if (!e.isIntersecting) continue;
				e.target.classList.add("in");
				io.unobserve(e.target);
			}
		},
		{ rootMargin: "0px 0px -8% 0px" },
	);
	for (const el of items) io.observe(el);
}

function countUp() {
	if (reduced || !("IntersectionObserver" in window)) return;
	const io = new IntersectionObserver((entries) => {
		for (const e of entries) {
			if (!e.isIntersecting) continue;
			io.unobserve(e.target);
			const el = e.target;
			const target = Number(el.textContent);
			if (!Number.isInteger(target) || target <= 0) continue;
			const start = performance.now();
			const step = (now) => {
				const t = Math.min((now - start) / 1100, 1);
				const eased = 1 - (1 - t) ** 3;
				el.textContent = String(Math.round(target * eased));
				if (t < 1) requestAnimationFrame(step);
			};
			requestAnimationFrame(step);
		}
	});
	for (const el of document.querySelectorAll(".numbers .value")) io.observe(el);
}

// ---- anonymous visit counts (see privacy.html) -----------------------------
// No cookies, no storage, same origin only. Skipped entirely when the browser
// sends Global Privacy Control or Do Not Track.

const optedOut =
	navigator.globalPrivacyControl === true || navigator.doNotTrack === "1";

function beacon(path, data) {
	if (optedOut || !navigator.sendBeacon) return;
	try {
		navigator.sendBeacon(path, JSON.stringify(data));
	} catch {
		// Counting must never break the page.
	}
}

function countVisit() {
	let referrer = "";
	try {
		const r = new URL(document.referrer);
		if (r.origin !== location.origin) referrer = r.origin;
	} catch {
		// No referrer, or not a URL.
	}
	beacon("/api/hit", { p: location.pathname, r: referrer });
}

/** Which counted link, if any, an address is. */
function clickTarget(a) {
	let u;
	try {
		u = new URL(a.href, location.href);
	} catch {
		return null;
	}
	if (u.hostname === "github.com") return "github";
	if (u.origin !== location.origin) return null;
	if (u.pathname.startsWith("/download/")) return "download";
	if (u.pathname.endsWith("/getting-started.html")) return "get-started";
	if (u.pathname.endsWith("/feedback.html")) return "feedback";
	if (u.pathname.startsWith("/docs/")) return "docs";
	return null;
}

function countClicks() {
	document.addEventListener("click", (ev) => {
		const a =
			ev.target instanceof Element ? ev.target.closest("a[href]") : null;
		const t = a ? clickTarget(a) : null;
		if (t) beacon("/api/click", { t });
	});
}

// ---- feedback form ---------------------------------------------------------

const FIELD_NAMES = {
	topic: "Topic",
	useCase: "Use",
	message: "Feedback",
	name: "Name",
	email: "Email",
	contactOk: "Reply",
};

function feedbackForm() {
	const form = document.getElementById("feedback-form");
	if (!form) return;
	const status = document.getElementById("fb-status");
	const message = document.getElementById("fb-message");
	const count = document.getElementById("fb-count");
	const button = form.querySelector("button[type=submit]");
	message.addEventListener("input", () => {
		count.textContent = String(message.value.length);
	});
	const fallback = document.getElementById("fb-fallback");
	const say = (text, kind) => {
		status.textContent = text;
		status.dataset.kind = kind;
		// When sending fails, offer GitHub issues as another way in.
		if (fallback) fallback.hidden = kind !== "error-send";
		if (kind === "error-send") status.dataset.kind = "error";
	};
	form.addEventListener("submit", async (ev) => {
		ev.preventDefault();
		const data = new FormData(form);
		const body = {
			topic: String(data.get("topic") ?? ""),
			useCase: String(data.get("useCase") ?? ""),
			message: String(data.get("message") ?? ""),
			name: String(data.get("name") ?? ""),
			email: String(data.get("email") ?? ""),
			contactOk: data.get("contactOk") === "on",
			website: String(data.get("website") ?? ""),
		};
		if (body.message.trim().length < 10) {
			say("Please write at least 10 characters.", "error");
			message.focus();
			return;
		}
		if (body.contactOk && body.email.trim() === "") {
			say("Please add your email if you would like a reply.", "error");
			document.getElementById("fb-email").focus();
			return;
		}
		button.disabled = true;
		say("Sending…", "info");
		try {
			const res = await fetch("/api/feedback", {
				method: "POST",
				headers: { "Content-Type": "application/json" },
				body: JSON.stringify(body),
				credentials: "omit",
			});
			const out = await res.json().catch(() => ({}));
			if (res.ok && typeof out.ref === "string") {
				form.reset();
				count.textContent = "0";
				say(
					`Thank you! Your feedback was received. Reference: ${out.ref}`,
					"ok",
				);
			} else if (res.status === 422 && out.fields) {
				const parts = Object.entries(out.fields).map(
					([k, v]) => `${FIELD_NAMES[k] ?? k} ${v}`,
				);
				say(`Please check: ${parts.join("; ")}.`, "error");
			} else if (res.status === 429) {
				say(
					"Thanks, that is a lot of feedback at once. Please try again in an hour.",
					"error",
				);
			} else {
				say("Sorry, the feedback could not be sent right now.", "error-send");
			}
		} catch {
			say("Sorry, the feedback could not be sent right now.", "error-send");
		} finally {
			button.disabled = false;
		}
	});
}

document.addEventListener("DOMContentLoaded", () => {
	copyButtons();
	reveals();
	countUp();
	feedbackForm();
	countClicks();
	countVisit();
});
