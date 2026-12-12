import type { Vector3 } from "../../src/domain/types.ts";
import { ValidationError } from "../../src/domain/validation.ts";
import {
	type Camera,
	type CharTrace,
	clampPitch,
	greatCircle,
	type Projected,
	project,
	type SphereModel,
} from "./sphere.ts";
import { glyphLabel } from "./tape.ts";

const SLOPE_NAME: Readonly<Record<string, string>> = {
	"/": "/ 45°",
	"|": "| 90°",
	"\\": "\\ 135°",
};
const BLINK_MS = 450;
const BASE_STEP_MS = 140;
const HIT_RADIUS = 14;

function byId<T extends HTMLElement>(id: string): T {
	const el = document.getElementById(id);
	if (!el) throw new Error(`missing #${id}`);
	return el as T;
}

const fmt = (v: Vector3) => `(${v.map((n) => n.toFixed(3)).join(", ")})`;

interface Hotspot {
	x: number;
	y: number;
	label: string;
}

/**
 * Draws the language sphere on a canvas and plays the written text on it:
 * for each character its plane lights up, then each of its 13 strokes
 * blinks at the point its vector touches the sphere.
 */
export class SphereView {
	private readonly canvas = byId<HTMLCanvasElement>("sphere");
	private readonly ctx: CanvasRenderingContext2D;
	private readonly speed = byId<HTMLInputElement>("sphere-speed");
	private readonly playButton = byId<HTMLButtonElement>("sphere-play");
	private readonly tip = byId<HTMLDivElement>("sphere-tip");
	private readonly reducedMotion = matchMedia(
		"(prefers-reduced-motion: reduce)",
	);

	private camera: Camera = { yaw: -0.6, pitch: 0.35 };
	private traces: CharTrace[] = [];
	private playing = false;
	private clock = 0; // ms of animation played
	private last = 0;
	private dragging: { x: number; y: number } | null = null;
	private hotspots: Hotspot[] = [];
	private readonly probes = new Map<string, HTMLSpanElement>();
	private width = 0;
	private height = 0;

	constructor(
		private readonly model: SphereModel,
		private readonly language: HTMLSelectElement,
	) {
		const ctx = this.canvas.getContext("2d");
		if (!ctx) throw new Error("canvas 2d not available");
		this.ctx = ctx;
	}

	start(): void {
		this.playButton.addEventListener("click", () =>
			this.playing ? this.pause() : this.play(),
		);
		byId("sphere-replay").addEventListener("click", () => {
			this.clock = 0;
			this.play();
		});
		this.bindPointer();
		new ResizeObserver(() => this.resize()).observe(this.canvas);
		this.resize();
		requestAnimationFrame((t) => this.frame(t));
	}

	setText(text: string): void {
		try {
			this.traces = this.model.trace(text, this.language.value);
		} catch (error) {
			if (!(error instanceof ValidationError)) throw error;
			this.traces = [];
		}
		this.clock = 0;
		if (this.reducedMotion.matches) {
			// No autoplay: show the whole text at once, user can press Play.
			this.clock = this.totalMs();
			this.pause();
		} else {
			this.play();
		}
	}

	private play(): void {
		if (this.clock >= this.totalMs()) this.clock = 0;
		this.playing = true;
		this.playButton.textContent = "Pause";
	}

	private pause(): void {
		this.playing = false;
		this.playButton.textContent = "Play";
	}

	private stepMs(): number {
		const s = Number(this.speed.value);
		return BASE_STEP_MS / (Number.isFinite(s) && s > 0 ? s : 1);
	}

	private totalMs(): number {
		return this.traces.length * 13 * this.stepMs();
	}

	private frame(now: number): void {
		const dt = this.last ? Math.min(now - this.last, 100) : 0;
		this.last = now;
		if (this.playing) {
			this.clock += dt;
			if (this.clock >= this.totalMs() + BLINK_MS) this.pause();
		}
		if (!this.dragging && !this.reducedMotion.matches) {
			this.camera.yaw += dt * 0.00012;
		}
		this.draw();
		requestAnimationFrame((t) => this.frame(t));
	}

	private resize(): void {
		const ratio = Math.min(window.devicePixelRatio || 1, 3);
		this.width = this.canvas.clientWidth;
		this.height = this.canvas.clientHeight;
		this.canvas.width = Math.round(this.width * ratio);
		this.canvas.height = Math.round(this.height * ratio);
		this.ctx.setTransform(ratio, 0, 0, ratio, 0, 0);
	}

	/**
	 * Resolved theme colours. The CSS tokens use light-dark(), which canvas
	 * can't parse, so read them back through probe elements as plain rgb().
	 */
	private theme() {
		const probe = (name: string, fallback: string) => {
			let el = this.probes.get(name);
			if (!el) {
				el = document.createElement("span");
				el.hidden = true;
				el.style.color = `var(--color-${name})`;
				this.canvas.parentElement?.append(el);
				this.probes.set(name, el);
			}
			return getComputedStyle(el).color || fallback;
		};
		return {
			ink: probe("ink", "#151515"),
			mute: probe("mute", "#6b6b6b"),
			rule: probe("rule", "#d9d9d6"),
			signal: probe("signal", "#e4002b"),
		};
	}

	private draw(): void {
		const { ctx, width, height } = this;
		const theme = this.theme();
		const cx = width / 2;
		const cy = height / 2;
		const r = Math.min(width, height) * 0.4;
		const at = (v: Vector3): Projected => project(v, this.camera, r, cx, cy);
		ctx.clearRect(0, 0, width, height);

		const step = this.stepMs();
		const index = Math.floor(this.clock / step);
		const charIndex = Math.min(Math.floor(index / 13), this.traces.length - 1);
		const current = this.traces[charIndex];
		const done = index >= this.traces.length * 13;

		// Sphere outline and equator.
		ctx.lineWidth = 1;
		ctx.strokeStyle = theme.rule;
		ctx.beginPath();
		ctx.arc(cx, cy, r, 0, 2 * Math.PI);
		ctx.stroke();
		this.polyline(
			Array.from({ length: 97 }, (_, i): Vector3 => {
				const a = (2 * Math.PI * i) / 96;
				return [Math.cos(a), Math.sin(a), 0];
			}).map(at),
			theme.rule,
			1,
			[3, 4],
		);

		// Shared vertical axis: every plane contains it, every '|' lands on top.
		const north = at([0, 0, 1]);
		const south = at([0, 0, -1]);
		this.polyline([south, north], theme.mute, 1, [2, 3]);

		// Planes as great circles. Identity is the name label; colour only marks
		// state: active = signal, used by the text = ink, unused = faint rule.
		const used = new Set(this.traces.map((t) => t.planeIndex));
		const labels: { x: number; y: number; text: string; active: boolean }[] =
			[];
		this.model.planes.forEach((plane, i) => {
			const active = !done && current?.planeIndex === i;
			const isUsed = used.has(i);
			this.polyline(
				greatCircle(plane.planeAngle).map(at),
				active ? theme.signal : isUsed ? theme.ink : theme.rule,
				active ? 3 : isUsed ? 1.5 : 1,
				undefined,
				active ? 1 : isUsed ? 0.7 : 1,
			);
			if (!active && !isUsed) return;
			// Label at whichever end of the plane's equator faces the viewer.
			const ux = Math.cos(plane.planeAngle);
			const uy = Math.sin(plane.planeAngle);
			const a = at([ux * 1.08, uy * 1.08, 0]);
			const b = at([-ux * 1.08, -uy * 1.08, 0]);
			const p = a.depth >= b.depth ? a : b;
			labels.push({ x: p.x, y: p.y + 16, text: plane.name, active });
		});
		// Nudge labels apart so names never sit on top of each other.
		labels.sort((l, m) => l.x - m.x);
		ctx.textAlign = "center";
		for (const [k, l] of labels.entries()) {
			ctx.font = `${l.active ? 700 : 600} 12px Archivo, sans-serif`;
			const w = ctx.measureText(l.text).width + 8;
			for (const prev of labels.slice(0, k)) {
				const pw = ctx.measureText(prev.text).width + 8;
				if (
					Math.abs(prev.x - l.x) < (w + pw) / 2 &&
					Math.abs(prev.y - l.y) < 15
				) {
					l.y = prev.y + 15;
				}
			}
			ctx.fillStyle = l.active ? theme.signal : theme.ink;
			ctx.fillText(l.text, l.x, l.y);
		}

		// Heat: every stroke already written leaves a dot sized by how often it hit.
		const hits = new Map<
			string,
			{ p: Vector3; n: number; plane: number; stroke: string }
		>();
		const played = Math.min(index, this.traces.length * 13);
		for (let k = 0; k < played; k++) {
			const t = this.traces[Math.floor(k / 13)];
			const s = t?.strokes[k % 13];
			if (!t || !s) continue;
			const key = s.stroke === "|" ? "pole" : `${t.planeIndex}:${s.stroke}`;
			const h = hits.get(key) ?? {
				p: s.point,
				n: 0,
				plane: t.planeIndex,
				stroke: s.stroke,
			};
			h.n++;
			hits.set(key, h);
		}
		this.hotspots = [];
		for (const h of hits.values()) {
			const p = at(h.p);
			const size = Math.min(3 + Math.sqrt(h.n) * 1.6, 14);
			ctx.globalAlpha = p.depth < 0 ? 0.4 : 0.85;
			ctx.fillStyle = theme.ink;
			ctx.beginPath();
			ctx.arc(p.x, p.y, size, 0, 2 * Math.PI);
			ctx.fill();
			ctx.globalAlpha = 1;
			const where =
				h.stroke === "|"
					? "Top of the shared axis (all planes)"
					: `${this.model.planes[h.plane]?.name ?? ""} plane`;
			this.hotspots.push({
				x: p.x,
				y: p.y,
				label: `${where} · ${SLOPE_NAME[h.stroke] ?? h.stroke} · ${h.n} stroke${h.n === 1 ? "" : "s"} · ${fmt(h.p)}`,
			});
		}

		// One point per character on its plane (option 3): each letter labelled
		// at its own place, so an alphabet reads along its circle.
		const started = Math.min(
			Math.floor(index / 13) + (done ? 0 : 1),
			this.traces.length,
		);
		const placed = new Map<string, CharTrace>();
		for (const t of this.traces.slice(0, started)) {
			placed.set(`${t.planeIndex}:${t.codePoint}`, t);
		}
		ctx.textAlign = "left";
		ctx.font = "600 13px Archivo, sans-serif";
		for (const t of placed.values()) {
			const p = at(t.place);
			const isCurrent = !done && t === current;
			ctx.globalAlpha = p.depth < 0 ? 0.35 : 1;
			ctx.fillStyle = isCurrent ? theme.signal : theme.ink;
			ctx.beginPath();
			ctx.arc(p.x, p.y, isCurrent ? 4.5 : 3, 0, 2 * Math.PI);
			ctx.fill();
			ctx.fillText(glyphLabel(t.char), p.x + 6, p.y - 5);
			ctx.globalAlpha = 1;
			this.hotspots.push({
				x: p.x,
				y: p.y,
				label: `${glyphLabel(t.char)} on the ${t.plane.name} plane at ${fmt(t.place)} · grid cell (${t.cell.x}, ${t.cell.y}, ${t.cell.z})`,
			});
		}

		// The live stroke: a ray from the centre to its point, blinking.
		if (current && !done && this.playing) {
			const s = current.strokes[index % 13];
			if (s) {
				const into = (this.clock % step) / step;
				const glow = 1 - into;
				const p = at(s.point);
				const color = theme.signal;
				this.polyline([at([0, 0, 0]), p], color, 2, undefined, 0.5 + glow / 2);
				ctx.save();
				ctx.shadowColor = color;
				ctx.shadowBlur = 24 * glow + 6;
				ctx.fillStyle = color;
				ctx.beginPath();
				ctx.arc(p.x, p.y, 6 + 6 * glow, 0, 2 * Math.PI);
				ctx.fill();
				ctx.restore();
			}
			// The character's own vector: mean of its 13 stroke vectors.
			const m = at(current.mean);
			this.polyline([at([0, 0, 0]), m], theme.ink, 1.5, [4, 3]);
			ctx.fillStyle = theme.ink;
			ctx.beginPath();
			ctx.arc(m.x, m.y, 3.5, 0, 2 * Math.PI);
			ctx.fill();
		}

		this.updateHud(current, index, done);
	}

	private polyline(
		points: Projected[],
		color: string,
		width: number,
		dash?: number[],
		alpha = 1,
	): void {
		const { ctx } = this;
		ctx.strokeStyle = color;
		ctx.lineWidth = width;
		ctx.setLineDash(dash ?? []);
		for (let i = 1; i < points.length; i++) {
			const a = points[i - 1];
			const b = points[i];
			if (!a || !b) continue;
			ctx.globalAlpha = alpha * (a.depth + b.depth < 0 ? 0.35 : 1);
			ctx.beginPath();
			ctx.moveTo(a.x, a.y);
			ctx.lineTo(b.x, b.y);
			ctx.stroke();
		}
		ctx.globalAlpha = 1;
		ctx.setLineDash([]);
	}

	private lastHud = "";

	private updateHud(
		current: CharTrace | undefined,
		index: number,
		done: boolean,
	): void {
		const key = `${current?.char}|${index}|${done}|${this.traces.length}`;
		if (key === this.lastHud) return;
		this.lastHud = key;
		const char = byId("sphere-char");
		const info = byId("sphere-info");
		const row = byId("sphere-strokes");
		if (!current) {
			char.textContent = "–";
			byId("sphere-plane").textContent = "";
			info.textContent = "Type in the text box above to write on the sphere.";
			row.replaceChildren();
			return;
		}
		const strokeIndex = done ? -1 : index % 13;
		const s = current.strokes[strokeIndex];
		char.textContent = glyphLabel(current.char);
		byId("sphere-plane").textContent = done
			? ""
			: `${current.plane.name} plane`;
		info.textContent = done
			? `Done: ${this.traces.length} characters, ${this.traces.length * 13} strokes.`
			: `${current.plane.name} plane · stroke ${strokeIndex + 1} of 13 · ${
					s ? `${SLOPE_NAME[s.stroke]} → ${fmt(s.point)}` : ""
				} · character vector ${fmt(current.mean)} · point ${fmt(current.place)} · grid cell (${current.cell.x}, ${current.cell.y}, ${current.cell.z})`;
		row.replaceChildren(
			...current.strokes.map((st, i) => {
				const span = document.createElement("span");
				span.textContent = st.stroke;
				span.className =
					i === strokeIndex
						? "rounded bg-signal px-1 text-paper"
						: "px-1 text-mute";
				return span;
			}),
		);
	}

	private bindPointer(): void {
		this.canvas.addEventListener("pointerdown", (e) => {
			this.dragging = { x: e.clientX, y: e.clientY };
			this.canvas.setPointerCapture(e.pointerId);
		});
		this.canvas.addEventListener("pointerup", () => {
			this.dragging = null;
		});
		this.canvas.addEventListener("pointercancel", () => {
			this.dragging = null;
		});
		this.canvas.addEventListener("pointermove", (e) => {
			if (this.dragging) {
				this.camera = {
					yaw: this.camera.yaw + (e.clientX - this.dragging.x) * 0.01,
					pitch: clampPitch(
						this.camera.pitch + (e.clientY - this.dragging.y) * 0.01,
					),
				};
				this.dragging = { x: e.clientX, y: e.clientY };
				this.tip.hidden = true;
				return;
			}
			const box = this.canvas.getBoundingClientRect();
			const x = e.clientX - box.left;
			const y = e.clientY - box.top;
			const hit = this.hotspots.find(
				(h) => (h.x - x) ** 2 + (h.y - y) ** 2 <= HIT_RADIUS ** 2,
			);
			this.tip.hidden = !hit;
			if (hit) {
				this.tip.textContent = hit.label;
				this.tip.style.left = `${Math.min(x + 12, box.width - 220)}px`;
				this.tip.style.top = `${y + 12}px`;
			}
		});
		this.canvas.addEventListener("pointerleave", () => {
			this.tip.hidden = true;
		});
	}
}
