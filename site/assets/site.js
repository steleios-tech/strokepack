// Progressive enhancement only: pages work fully without this file.
//  - copy buttons on code blocks (copy the code, never the line numbers)
//  - sections fade in as they scroll into view
//  - the numbers on the home page count up once
//  - no network requests, no cookies, no storage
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

document.addEventListener("DOMContentLoaded", () => {
	copyButtons();
	reveals();
	countUp();
});
