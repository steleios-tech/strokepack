// Live fleet dashboard: polls /api/state; renders with textContent only.
const MEANING = {
	auth_failed: "Damaged, tampered or wrong key",
	key_missing: "No usable key on the device",
	rollback_refused: "Older than what the device runs",
	wrong_base: "Delta does not fit the device's version",
	too_large: "Over the size limit",
	io_error: "Pack missing or unreadable",
	bundle_invalid: "Unsafe or unexpected contents",
	signature_failed: "Not signed by the build server",
	start_failed: "New version could not start",
	health_failed: "Started, but failed its self-test",
	download_corrupt: "Damaged download (hash mismatch)",
	no_valid_slot: "Pre-flight check failed: no slot can run",
	manifest_expired: "Update manifest expired",
	offer_unsupported: "No pack in a hash suite the device verifies",
	no_report: "Never reported (offline?)",
	already_newer: "Already runs this release or newer",
	internal: "Unexpected error",
};
const STATUS = {
	passed: { label: "Passed", icon: "✓", cls: "s-passed", color: "var(--good)" },
	failed: {
		label: "Failed",
		icon: "✗",
		cls: "s-failed",
		color: "var(--critical)",
	},
	no_report: {
		label: "No report",
		icon: "?",
		cls: "s-no_report",
		color: "var(--warning)",
	},
	skipped: {
		label: "Already newer",
		icon: "»",
		cls: "s-skipped",
		color: "var(--skipped)",
	},
	pending: {
		label: "Pending",
		icon: "…",
		cls: "s-pending",
		color: "var(--pending)",
	},
	idle: { label: "Not offered", icon: "", cls: "", color: "var(--idle)" },
};
const $ = (sel, root = document) => root.querySelector(sel);
const el = (tag, props = {}, text) => {
	const e = Object.assign(document.createElement(tag), props);
	if (text !== undefined) e.textContent = text;
	return e;
};
const pct = (n, d) => (d === 0 ? "0%" : `${((100 * n) / d).toFixed(1)}%`);
const kind = (outcome) =>
	outcome === undefined
		? "idle"
		: outcome === "already_newer"
			? "skipped"
			: outcome === "passed" || outcome === "pending" || outcome === "no_report"
				? outcome
				: "failed";
const FLAG_TEXT = {
	blocked: "Blocked",
	flooding: "Flooding",
	impersonation: "Impersonated",
	replay: "Replay",
	not_enrolled: "Not enrolled",
};

function renderRollout(r, fleet, devices, node) {
	const s = r.summary;
	const noReport = s.byCode.no_report ?? 0;
	$(".r-label", node).textContent = r.label;
	const badge = $(".badge", node);
	badge.className = `badge ${r.status}`;
	badge.textContent =
		r.status === "stopped_security"
			? "⚠ Stopped: security alert"
			: r.status === "paused"
				? "✗ Paused: too many failures"
				: r.status === "complete"
					? "✓ Complete"
					: r.status === "rolling"
						? `Rolling: wave ${r.wave} of ${r.waves.length}`
						: "Waiting";
	$(".r-waves", node).textContent =
		`Waves of ${r.waves.join(" → ")} devices, in a fresh random order for this release. Offered to ${s.targeted} of ${fleet}; ${fleet - s.targeted} never received it.` +
		(r.heldBack.length > 0
			? ` ${r.heldBack.length} devices that failed the last good release were held back to the final wave.`
			: "");
	$(".r-recovered", node).textContent =
		s.recovered.retried + s.recovered.fallback > 0
			? `Recovered without help: ${s.recovered.retried} passed after re-downloading a damaged pack, ${s.recovered.fallback} passed by falling back to the full pack.`
			: "";

	const tiles = $(".tiles", node);
	tiles.replaceChildren();
	for (const [key, value, of] of [
		["idle", s.targeted, fleet],
		["passed", s.passed, s.targeted],
		["failed", s.failed - noReport, s.targeted],
		["no_report", noReport, s.targeted],
		["skipped", s.skipped, s.targeted],
		["pending", s.pending, s.targeted],
	]) {
		const t = el("div", { className: "tile" });
		const k = el("div", { className: "k" });
		if (key !== "idle")
			k.append(el("span", { className: `dot ${STATUS[key].cls}` }));
		k.append(
			el(
				"span",
				{},
				key === "idle" ? "Offered" : `${STATUS[key].icon} ${STATUS[key].label}`,
			),
		);
		t.append(
			k,
			el("div", { className: "v" }, String(value)),
			el(
				"div",
				{ className: "p" },
				`${pct(value, of)} of ${key === "idle" ? "fleet" : "offered"}`,
			),
		);
		tiles.append(t);
	}

	const bar = $(".bar", node);
	bar.replaceChildren();
	bar.setAttribute(
		"aria-label",
		`${s.passed} passed, ${s.failed - noReport} failed, ${noReport} no report, ${s.skipped} already newer, ${s.pending} pending, of ${fleet} devices`,
	);
	for (const [key, n] of [
		["passed", s.passed],
		["failed", s.failed - noReport],
		["no_report", noReport],
		["skipped", s.skipped],
		["pending", s.pending],
	]) {
		if (n > 0)
			bar.append(
				el("span", {
					className: STATUS[key].cls,
					style: `width:${(100 * n) / fleet}%`,
					title: `${STATUS[key].label}: ${n}`,
				}),
			);
	}

	// Only real failures here, so the total matches the "Failed" tile.
	// Devices that never reported have their own tile: a note below.
	const reasons = $(".reasons", node);
	reasons.replaceChildren();
	const rows = Object.entries(s.byCode)
		.filter(([code]) => code !== "no_report")
		.sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));
	if (rows.length === 0) {
		const tr = el("tr");
		tr.append(el("td", { colSpan: 3, className: "muted" }, "No failures"));
		reasons.append(tr);
	}
	for (const [code, n] of rows) {
		const tr = el("tr");
		const c = el("td");
		c.append(el("code", {}, code));
		tr.append(
			c,
			el("td", {}, MEANING[code] ?? ""),
			el("td", { className: "num" }, String(n)),
		);
		reasons.append(tr);
	}
	const foot = $(".reasons-foot", node);
	foot.replaceChildren();
	const failedTotal = rows.reduce((sum, [, n]) => sum + n, 0);
	if (failedTotal > 0) {
		const tr = el("tr", { className: "total" });
		tr.append(
			el("th", { scope: "row", colSpan: 2 }, "Total failed"),
			el("td", { className: "num" }, String(failedTotal)),
		);
		foot.append(tr);
	}
	if (noReport > 0) {
		const tr = el("tr", { className: "aside" });
		tr.append(
			el(
				"td",
				{ colSpan: 3, className: "muted" },
				`Not counted as failed: ${noReport} never reported (offline?); see the "No report" tile.`,
			),
		);
		foot.append(tr);
	}

	const legend = $(".legend", node);
	legend.replaceChildren();
	for (const key of [
		"passed",
		"failed",
		"no_report",
		"skipped",
		"pending",
		"idle",
	]) {
		const item = el("span");
		item.append(
			el("span", {
				className: `dot ${STATUS[key].cls}`,
				style:
					key === "idle"
						? "background:var(--idle);border:1px solid var(--axis)"
						: "",
			}),
			document.createTextNode(
				`${STATUS[key].icon} ${STATUS[key].label}`.trim(),
			),
		);
		legend.append(item);
	}
	const grid = $(".grid", node);
	grid.replaceChildren();
	for (const id of devices) {
		const outcome = s.devices[id];
		const k = kind(outcome);
		const meaning = outcome && MEANING[outcome] ? ` (${MEANING[outcome]})` : "";
		const cell = el(
			"li",
			{
				className: `cell ${STATUS[k].cls}`,
				title: `${id}: ${outcome ?? "not offered"}${meaning}`,
			},
			k === "failed" || k === "no_report" || k === "skipped"
				? STATUS[k].icon
				: "",
		);
		cell.setAttribute("aria-label", cell.title);
		grid.append(cell);
	}
}

const nodes = new Map();
async function refresh() {
	let state;
	try {
		state = await (await fetch("/api/state", { cache: "no-store" })).json();
	} catch {
		$("#phase").textContent = "Report server not reachable";
		return;
	}
	$("#phase").textContent = state.phase;
	renderAlerts(state.alerts);
	renderSuspicious(state.suspicious, state.blocked);
	for (const r of state.rollouts) {
		if (!nodes.has(r.release)) {
			const node = $("#rollout-t").content.firstElementChild.cloneNode(true);
			$("#rollouts").append(node);
			nodes.set(r.release, node);
		}
		renderRollout(r, state.fleet, state.devices, nodes.get(r.release));
	}
	const rejected = Object.entries(state.reports.rejected).sort(
		(a, b) => b[1] - a[1],
	);
	const totalRejected = rejected.reduce((n, [, c]) => n + c, 0);
	$("#reports-line").textContent =
		`${state.reports.accepted} accepted (signed by an enrolled device, fresh, valid) · ${totalRejected} rejected`;
	const rb = $("#rejected");
	rb.replaceChildren();
	if (rejected.length === 0) {
		const tr = el("tr");
		tr.append(el("td", { colSpan: 2, className: "muted" }, "None yet"));
		rb.append(tr);
	}
	for (const [reason, n] of rejected) {
		const tr = el("tr");
		const c = el("td");
		c.append(el("code", {}, reason));
		tr.append(c, el("td", { className: "num" }, String(n)));
		rb.append(tr);
	}
	const line = $("#audit-line");
	line.replaceChildren(
		document.createTextNode(
			`${state.audit.entries} entries, hash-chained · chain `,
		),
		el(
			"span",
			{ className: state.audit.chainValid ? "ok" : "bad" },
			state.audit.chainValid ? "✓ intact" : "✗ BROKEN",
		),
	);
	await refreshAudit();
}

function renderAlerts(alerts) {
	const box = $("#alerts");
	box.hidden = alerts.length === 0;
	if (alerts.length === 0) return;
	box.replaceChildren(
		el("h2", {}, `⚠ Security alert (${alerts.length})`),
		...alerts.map((a) =>
			el(
				"p",
				{},
				`${a.at.slice(11, 19)} UTC · ${a.message}. Refused by ${a.deviceId} (${a.code}). Check the build pipeline and who holds the fleet key.`,
			),
		),
	);
}

function renderSuspicious(list, blocked) {
	$("#sus-line").textContent =
		`Devices whose reports were refused, worst first. ${blocked.length} blocked for flooding (an operator must unblock them).`;
	const tb = $("#suspicious");
	tb.replaceChildren();
	if (list.length === 0) {
		const tr = el("tr");
		tr.append(el("td", { colSpan: 4, className: "muted" }, "None"));
		tb.append(tr);
	}
	for (const d of list) {
		const tr = el("tr");
		const dev = el("td");
		const link = el(
			"button",
			{ type: "button", className: "linkish" },
			d.deviceId,
		);
		link.addEventListener("click", () => {
			$("#audit-device").value = d.deviceId;
			$("#audit-kind").value = "all";
			refreshAudit();
		});
		dev.append(link);
		const flags = el("td");
		for (const f of d.flags) {
			flags.append(el("span", { className: "flag" }, FLAG_TEXT[f] ?? f));
		}
		if (d.flags.length === 0)
			flags.append(el("span", { className: "muted" }, "—"));
		const why = Object.entries(d.reasons)
			.sort((x, y) => y[1] - x[1])
			.map(([r, n]) => `${r} ×${n}`)
			.join(", ");
		tr.append(
			dev,
			flags,
			el("td", {}, why),
			el("td", { className: "num" }, String(d.rejected)),
		);
		tb.append(tr);
	}
}

async function refreshAudit() {
	const kindSel = $("#audit-kind");
	const device = $("#audit-device");
	if (!device.checkValidity()) {
		$("#audit-count").textContent =
			"Device id: lowercase letters, digits and -";
		return;
	}
	const q = new URLSearchParams({ filter: kindSel.value, limit: "25" });
	if (device.value !== "") q.set("device", device.value);
	let res;
	try {
		res = await (await fetch(`/api/audit?${q}`, { cache: "no-store" })).json();
	} catch {
		return;
	}
	if (res.error) {
		$("#audit-count").textContent = res.error;
		return;
	}
	$("#audit-count").textContent =
		`${res.total} matching · showing newest ${res.entries.length}`;
	const ab = $("#audit");
	ab.replaceChildren();
	if (res.entries.length === 0) {
		const tr = el("tr");
		tr.append(
			el("td", { colSpan: 5, className: "muted" }, "No matching entries"),
		);
		ab.append(tr);
	}
	for (const e of res.entries) {
		const tr = el("tr");
		const hash = el("td");
		hash.append(el("code", {}, `${e.hash.slice(0, 12)}…`));
		tr.append(
			el("td", { className: "num" }, String(e.n)),
			el("td", {}, e.at.slice(11, 23)),
			el("td", {}, e.deviceId ?? "—"),
			el(
				"td",
				{ className: e.accepted ? "ok" : "bad" },
				e.accepted ? "✓ accepted" : `✗ ${e.reason}`,
			),
			hash,
		);
		ab.append(tr);
	}
}

$("#audit-filter").addEventListener("submit", (ev) => {
	ev.preventDefault();
	refreshAudit();
});
$("#audit-kind").addEventListener("change", () => refreshAudit());
$("#audit-clear").addEventListener("click", () => {
	$("#audit-device").value = "";
	$("#audit-kind").value = "all";
	refreshAudit();
});
refresh();
setInterval(refresh, 700);
