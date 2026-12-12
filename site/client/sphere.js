// The hero animation: the language sphere drawn in strokes, with signed
// sealed update packets flying out to an orbit of drones, chips and cars.
//
// Progressive enhancement: the page is complete without this file. It runs
// only with WebGL, renders a single still frame for prefers-reduced-motion,
// and pauses when the hero is off screen or the tab is hidden.
import {
	AdditiveBlending,
	BufferAttribute,
	BufferGeometry,
	CanvasTexture,
	Color,
	Group,
	LineBasicMaterial,
	LineLoop,
	NormalBlending,
	PerspectiveCamera,
	Points,
	PointsMaterial,
	Scene,
	Sprite,
	SpriteMaterial,
	SRGBColorSpace,
	Vector3,
	WebGLRenderer,
} from "three";

// Additive glow reads well on a dark page but washes out on a white one, so
// light mode uses deeper colours with normal blending.
const DARK = window.matchMedia("(prefers-color-scheme: dark)").matches;
const TURQUOISE = new Color(DARK ? "#22d3ee" : "#0891b2");
const GREEN = new Color(DARK ? "#34d399" : "#059669");
const VERIFIED = new Color(DARK ? "#4ade80" : "#16a34a");
const BLEND = DARK ? AdditiveBlending : NormalBlending;
const RING_OPACITY = DARK ? 0.16 : 0.3;
const GLYPHS = ["\\", "|", "/"];
const POINTS = 900;
const PLANES = 12;
const DEVICES = 9;

/** A white stroke glyph on a transparent square, used as a point sprite. */
function glyphTexture(glyph) {
	const c = document.createElement("canvas");
	c.width = c.height = 64;
	const g = c.getContext("2d");
	g.strokeStyle = "#ffffff";
	g.lineWidth = 9;
	g.lineCap = "round";
	g.beginPath();
	if (glyph === "\\") {
		g.moveTo(18, 12);
		g.lineTo(46, 52);
	} else if (glyph === "/") {
		g.moveTo(46, 12);
		g.lineTo(18, 52);
	} else {
		g.moveTo(32, 10);
		g.lineTo(32, 54);
	}
	g.stroke();
	const t = new CanvasTexture(c);
	t.colorSpace = SRGBColorSpace;
	return t;
}

/**
 * Icons are white silhouettes on a transparent 128px square, so a sprite's
 * colour tints them. Inner details are cut out (destination-out) rather than
 * painted dark, so they read on light and dark pages alike.
 */
function iconCanvas(draw) {
	const c = document.createElement("canvas");
	c.width = c.height = 128;
	const g = c.getContext("2d");
	g.fillStyle = "#ffffff";
	g.strokeStyle = "#ffffff";
	g.lineCap = "round";
	g.lineJoin = "round";
	draw(g);
	const t = new CanvasTexture(c);
	t.colorSpace = SRGBColorSpace;
	return t;
}

/** Runs `draw` with paint that erases, for cut-out details. */
function cut(g, draw) {
	g.save();
	g.globalCompositeOperation = "destination-out";
	draw();
	g.restore();
}

function circle(g, x, y, r) {
	g.beginPath();
	g.arc(x, y, r, 0, Math.PI * 2);
	g.fill();
}

/** A microcontroller: a package with pins on all four sides and a die mark. */
function chipIcon(g) {
	g.beginPath();
	g.roundRect(30, 30, 68, 68, 12);
	g.fill();
	for (let i = 0; i < 4; i++) {
		const o = 38 + i * 16;
		g.fillRect(o, 12, 8, 16);
		g.fillRect(o, 100, 8, 16);
		g.fillRect(12, o, 16, 8);
		g.fillRect(100, o, 16, 8);
	}
	cut(g, () => {
		g.lineWidth = 6;
		g.beginPath();
		g.roundRect(46, 46, 36, 36, 6);
		g.stroke();
		circle(g, 40, 40, 4);
	});
}

/** A quadcopter seen from above: four arms, four rotors, a body with a camera. */
function droneIcon(g) {
	const ends = [
		[30, 30],
		[98, 30],
		[30, 98],
		[98, 98],
	];
	g.lineWidth = 10;
	for (const [x, y] of ends) {
		g.beginPath();
		g.moveTo(64, 64);
		g.lineTo(x, y);
		g.stroke();
	}
	g.lineWidth = 7;
	for (const [x, y] of ends) {
		g.beginPath();
		g.arc(x, y, 20, 0, Math.PI * 2);
		g.stroke();
		circle(g, x, y, 6);
	}
	g.beginPath();
	g.roundRect(46, 46, 36, 36, 10);
	g.fill();
	cut(g, () => circle(g, 64, 64, 7));
}

/** A car in profile: body, cabin with two windows, two wheels. */
function carIcon(g) {
	g.beginPath();
	g.moveTo(34, 62);
	g.lineTo(46, 36);
	g.lineTo(84, 36);
	g.lineTo(100, 62);
	g.closePath();
	g.fill();
	g.beginPath();
	g.roundRect(8, 58, 112, 32, 13);
	g.fill();
	cut(g, () => {
		g.beginPath();
		g.moveTo(44, 60);
		g.lineTo(51, 43);
		g.lineTo(62, 43);
		g.lineTo(62, 60);
		g.closePath();
		g.fill();
		g.beginPath();
		g.moveTo(68, 60);
		g.lineTo(68, 43);
		g.lineTo(80, 43);
		g.lineTo(91, 60);
		g.closePath();
		g.fill();
		circle(g, 36, 92, 19);
		circle(g, 92, 92, 19);
	});
	circle(g, 36, 92, 14);
	circle(g, 92, 92, 14);
	cut(g, () => {
		circle(g, 36, 92, 5);
		circle(g, 92, 92, 5);
	});
}

/** The update packet: a sealed envelope whose wax seal carries a check mark. */
function packetIcon(g) {
	g.beginPath();
	g.roundRect(10, 28, 108, 74, 12);
	g.fill();
	cut(g, () => {
		g.lineWidth = 7;
		g.beginPath();
		g.moveTo(20, 38);
		g.lineTo(64, 72);
		g.lineTo(108, 38);
		g.stroke();
		circle(g, 64, 74, 21);
	});
	circle(g, 64, 74, 16);
	cut(g, () => {
		g.lineWidth = 6;
		g.beginPath();
		g.moveTo(56, 74);
		g.lineTo(62, 80);
		g.lineTo(73, 67);
		g.stroke();
	});
}

const DEVICE_ICONS = [droneIcon, chipIcon, carIcon];

/** Even points on a sphere (Fibonacci lattice), split by glyph. */
function sphereGlyphs(radius) {
	const byGlyph = [[], [], []];
	const colors = [[], [], []];
	const golden = Math.PI * (3 - Math.sqrt(5));
	for (let i = 0; i < POINTS; i++) {
		const y = 1 - (i / (POINTS - 1)) * 2;
		const r = Math.sqrt(1 - y * y);
		const a = golden * i;
		// The glyph is a base-3 digit of the point's index: the sphere is
		// literally written in strokes.
		const k = Math.floor(i / 3 ** (i % 3)) % 3;
		byGlyph[k].push(
			Math.cos(a) * r * radius,
			y * radius,
			Math.sin(a) * r * radius,
		);
		const c = TURQUOISE.clone().lerp(GREEN, (y + 1) / 2);
		colors[k].push(c.r, c.g, c.b);
	}
	return GLYPHS.map((glyph, k) => {
		const geo = new BufferGeometry();
		geo.setAttribute(
			"position",
			new BufferAttribute(new Float32Array(byGlyph[k]), 3),
		);
		geo.setAttribute(
			"color",
			new BufferAttribute(new Float32Array(colors[k]), 3),
		);
		return new Points(
			geo,
			new PointsMaterial({
				size: 0.115,
				map: glyphTexture(glyph),
				vertexColors: true,
				transparent: true,
				depthWrite: false,
				blending: BLEND,
				opacity: DARK ? 0.95 : 0.85,
			}),
		);
	});
}

/** Faint great circles: the language planes, each at its own angle. */
function planeRings(radius) {
	const group = new Group();
	const segments = 96;
	for (let p = 0; p < PLANES; p++) {
		const pts = new Float32Array(segments * 3);
		for (let s = 0; s < segments; s++) {
			const t = (s / segments) * Math.PI * 2;
			pts[s * 3] = Math.cos(t) * radius;
			pts[s * 3 + 1] = Math.sin(t) * radius;
			pts[s * 3 + 2] = 0;
		}
		const geo = new BufferGeometry();
		geo.setAttribute("position", new BufferAttribute(pts, 3));
		const ring = new LineLoop(
			geo,
			new LineBasicMaterial({
				color: TURQUOISE.clone().lerp(GREEN, p / PLANES),
				transparent: true,
				opacity: RING_OPACITY,
			}),
		);
		ring.rotation.y = (p / PLANES) * Math.PI;
		ring.rotation.x = 0.35;
		group.add(ring);
	}
	return group;
}

function start(canvas) {
	const stage = canvas.parentElement;
	let renderer;
	try {
		renderer = new WebGLRenderer({
			canvas,
			antialias: true,
			alpha: true,
			powerPreference: "low-power",
		});
	} catch {
		return; // No WebGL: the CSS fallback stays visible.
	}
	renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));
	const scene = new Scene();
	const camera = new PerspectiveCamera(40, 1, 0.1, 50);
	camera.position.set(0, 0.35, 5.2);
	camera.lookAt(0, 0, 0);

	const sphere = new Group();
	for (const p of sphereGlyphs(1.25)) sphere.add(p);
	sphere.add(planeRings(1.27));
	scene.add(sphere);

	// The fleet: devices on a tilted orbit around the sphere.
	const fleet = new Group();
	fleet.rotation.x = 0.28;
	const devTex = DEVICE_ICONS.map(iconCanvas);
	const devices = [];
	for (let i = 0; i < DEVICES; i++) {
		const m = new SpriteMaterial({
			map: devTex[i % devTex.length],
			color: TURQUOISE.clone(),
			transparent: true,
			depthWrite: false,
		});
		const s = new Sprite(m);
		const a = (i / DEVICES) * Math.PI * 2;
		s.position.set(
			Math.cos(a) * 2.05,
			Math.sin(a * 2) * 0.12,
			Math.sin(a) * 2.05,
		);
		s.scale.setScalar(0.26);
		s.userData = { flash: 0 };
		fleet.add(s);
		devices.push(s);
	}
	scene.add(fleet);

	// Packets: sealed envelopes that fly from the sphere's surface to a device.
	const packetTex = iconCanvas(packetIcon);
	const packets = [];
	const tmp = new Vector3();
	function launch() {
		const target = devices[Math.floor(Math.random() * devices.length)];
		const from = new Vector3().randomDirection().multiplyScalar(1.25);
		const m = new SpriteMaterial({
			map: packetTex,
			color: TURQUOISE.clone(),
			transparent: true,
			depthWrite: false,
			blending: BLEND,
		});
		const s = new Sprite(m);
		s.scale.setScalar(0.19);
		scene.add(s);
		packets.push({ s, from, target, t: 0 });
	}

	function resize() {
		const w = stage.clientWidth;
		const h = stage.clientHeight;
		if (w === 0 || h === 0) return;
		renderer.setSize(w, h, false);
		camera.aspect = w / h;
		camera.updateProjectionMatrix();
	}
	new ResizeObserver(resize).observe(stage);
	resize();

	// A little parallax with the pointer.
	let px = 0;
	let py = 0;
	stage.addEventListener("pointermove", (ev) => {
		const r = stage.getBoundingClientRect();
		px = ((ev.clientX - r.left) / r.width - 0.5) * 0.4;
		py = ((ev.clientY - r.top) / r.height - 0.5) * 0.25;
	});

	const reduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
	let last = performance.now();
	let sinceLaunch = 0;
	let running = false;
	let visible = true;

	function frame(now) {
		const dt = Math.min((now - last) / 1000, 0.05);
		last = now;
		sphere.rotation.y += dt * 0.18;
		sphere.rotation.x += (py - sphere.rotation.x) * 0.04;
		fleet.rotation.y -= dt * 0.08;
		camera.position.x += (px - camera.position.x) * 0.04;
		camera.lookAt(0, 0, 0);

		sinceLaunch += dt;
		if (sinceLaunch > 0.45 && packets.length < 14) {
			sinceLaunch = 0;
			launch();
		}
		for (let i = packets.length - 1; i >= 0; i--) {
			const p = packets[i];
			p.t += dt * 0.55;
			const fromW = p.from.clone().applyMatrix4(sphere.matrixWorld);
			p.target.getWorldPosition(tmp);
			// Arc outward: a quadratic curve through a point above the midpoint.
			const mid = fromW.clone().add(tmp).multiplyScalar(0.5);
			mid.addScaledVector(mid.clone().normalize(), 0.7);
			const t = Math.min(p.t, 1);
			const a = fromW.clone().lerp(mid, t);
			const b = mid.clone().lerp(tmp, t);
			p.s.position.copy(a.lerp(b, t));
			p.s.material.color.copy(TURQUOISE).lerp(GREEN, t);
			if (p.t >= 1) {
				p.target.userData.flash = 1;
				scene.remove(p.s);
				p.s.material.dispose();
				packets.splice(i, 1);
			}
		}
		for (const d of devices) {
			const f = d.userData.flash;
			d.material.color.copy(TURQUOISE).lerp(VERIFIED, f);
			d.scale.setScalar(0.26 + f * 0.08);
			d.userData.flash = Math.max(0, f - dt * 1.4);
		}
		renderer.render(scene, camera);
		if (running) requestAnimationFrame(frame);
	}

	function setRunning(on) {
		if (on === running) return;
		running = on;
		if (on) {
			last = performance.now();
			requestAnimationFrame(frame);
		}
	}

	stage.classList.add("live");
	if (reduced) {
		// One still frame: the sphere and fleet, no motion.
		devices[0].userData.flash = 1;
		renderer.render(scene, camera);
		frame(performance.now());
		return;
	}
	new IntersectionObserver((entries) => {
		visible = entries.some((e) => e.isIntersecting);
		setRunning(visible && !document.hidden);
	}).observe(stage);
	document.addEventListener("visibilitychange", () =>
		setRunning(visible && !document.hidden),
	);
}

const canvas = document.getElementById("sphere");
if (canvas instanceof HTMLCanvasElement) start(canvas);
