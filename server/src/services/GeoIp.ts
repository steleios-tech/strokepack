/**
 * Offline IP-to-country lookup from the DB-IP "IP to Country Lite" CSV
 * (CC BY 4.0, https://db-ip.com). Lines are "start,end,CC". IPv4 ranges are
 * kept as 32-bit numbers; IPv6 ranges by their first 64 bits, which is the
 * granularity country data is published at. Unknown or private addresses
 * give "ZZ". The IP itself is never stored, only the country it maps to.
 */
export const UNKNOWN = "ZZ";

export interface CountryLookup {
	country(ip: string): string;
}

/** Parses a dotted IPv4 address to a 32-bit number, or null. */
export function parseIPv4(s: string): number | null {
	const parts = s.split(".");
	if (parts.length !== 4) return null;
	let n = 0;
	for (const p of parts) {
		if (!/^(0|[1-9]\d{0,2})$/.test(p)) return null;
		const v = Number(p);
		if (v > 255) return null;
		n = n * 256 + v;
	}
	return n;
}

/** Parses an IPv6 address to its 8 groups, or null. Accepts "::" and a trailing dotted IPv4. */
export function parseIPv6(s: string): number[] | null {
	if (s.length > 45 || !/^[0-9a-fA-F:.]+$/.test(s)) return null;
	let text = s;
	let tail: number[] = [];
	const lastColon = text.lastIndexOf(":");
	if (text.includes(".")) {
		const v4 = parseIPv4(text.slice(lastColon + 1));
		if (v4 === null) return null;
		tail = [Math.floor(v4 / 65536), v4 % 65536];
		text = `${text.slice(0, lastColon + 1)}x`;
	}
	const halves = text.split("::");
	if (halves.length > 2) return null;
	const groups = (h: string) => (h === "" ? [] : h.split(":"));
	const head = groups(halves[0] ?? "");
	const rest = halves.length === 2 ? groups(halves[1] ?? "") : [];
	const toNums = (gs: string[]) => {
		const out: number[] = [];
		for (const g of gs) {
			if (g === "x") {
				out.push(...tail);
				continue;
			}
			if (!/^[0-9a-fA-F]{1,4}$/.test(g)) return null;
			out.push(Number.parseInt(g, 16));
		}
		return out;
	};
	const a = toNums(head);
	const b = toNums(rest);
	if (!a || !b) return null;
	if (halves.length === 1) return a.length === 8 ? a : null;
	const fill = 8 - a.length - b.length;
	if (fill < 1) return null;
	return [...a, ...new Array(fill).fill(0), ...b];
}

const high64 = (g: number[]): bigint =>
	g.slice(0, 4).reduce((acc, v) => (acc << 16n) | BigInt(v), 0n);

const COUNTRY = /^[A-Z]{2}$/;

type Starts = Uint32Array | BigUint64Array;

/** Copies the ranges into right-sized arrays ordered by start (DB-IP is already sorted, so the sort is usually skipped). */
function sortedRanges<T extends Starts>(
	starts: T,
	ends: T,
	codes: Uint16Array,
): [T, T, Uint16Array] {
	let sorted = true;
	for (let i = 1; i < starts.length && sorted; i++)
		if ((starts[i] as number) < (starts[i - 1] as number)) sorted = false;
	if (sorted) return [starts.slice() as T, ends.slice() as T, codes.slice()];
	const order = Array.from({ length: starts.length }, (_, i) => i).sort(
		(x, y) =>
			(starts[x] as number) < (starts[y] as number)
				? -1
				: (starts[x] as number) > (starts[y] as number)
					? 1
					: 0,
	);
	const s = starts.slice() as T;
	const e = ends.slice() as T;
	const c = codes.slice();
	order.forEach((from, to) => {
		s[to] = starts[from] as never;
		e[to] = ends[from] as never;
		c[to] = codes[from] as number;
	});
	return [s, e, c];
}

export class GeoIpIndex implements CountryLookup {
	private v4Start: Uint32Array = new Uint32Array(0);
	private v4End: Uint32Array = new Uint32Array(0);
	private v4Code: Uint16Array = new Uint16Array(0);
	private v6Start: BigUint64Array = new BigUint64Array(0);
	private v6End: BigUint64Array = new BigUint64Array(0);
	private v6Code: Uint16Array = new Uint16Array(0);
	private codes: string[] = [];

	/**
	 * Builds the index from CSV text; throws on any malformed line. Rows go
	 * straight into typed arrays sized from the line count (no per-row
	 * objects), so the full DB-IP file loads in little memory.
	 */
	static fromCsv(csv: string): GeoIpIndex {
		const idx = new GeoIpIndex();
		const codeOf = new Map<string, number>();
		let capacity = 1;
		for (let i = csv.indexOf("\n"); i !== -1; i = csv.indexOf("\n", i + 1))
			capacity++;
		const s4 = new Uint32Array(capacity);
		const e4 = new Uint32Array(capacity);
		const c4 = new Uint16Array(capacity);
		const s6 = new BigUint64Array(capacity);
		const e6 = new BigUint64Array(capacity);
		const c6 = new Uint16Array(capacity);
		let n4 = 0;
		let n6 = 0;
		let lineNo = 0;
		let pos = 0;
		while (pos <= csv.length) {
			let end = csv.indexOf("\n", pos);
			if (end === -1) end = csv.length;
			const line = csv.slice(pos, end).trim();
			pos = end + 1;
			lineNo++;
			if (line === "") continue;
			const c1 = line.indexOf(",");
			const c2 = c1 === -1 ? -1 : line.indexOf(",", c1 + 1);
			const cc = c2 === -1 ? "" : line.slice(c2 + 1);
			if (c1 === -1 || c2 === -1 || !COUNTRY.test(cc))
				throw new Error(`geoip line ${lineNo}: expected start,end,CC`);
			const a = line.slice(0, c1);
			const b = line.slice(c1 + 1, c2);
			let code = codeOf.get(cc);
			if (code === undefined) {
				if (idx.codes.length >= 0xffff)
					throw new Error("geoip: too many country codes");
				code = idx.codes.length;
				idx.codes.push(cc);
				codeOf.set(cc, code);
			}
			const v4a = parseIPv4(a);
			if (v4a !== null) {
				const v4b = parseIPv4(b);
				if (v4b === null || v4b < v4a)
					throw new Error(`geoip line ${lineNo}: bad IPv4 range`);
				s4[n4] = v4a;
				e4[n4] = v4b;
				c4[n4] = code;
				n4++;
				continue;
			}
			const ga = parseIPv6(a);
			const gb = parseIPv6(b);
			if (!ga || !gb) throw new Error(`geoip line ${lineNo}: bad address`);
			const ha = high64(ga);
			const hb = high64(gb);
			if (hb < ha) throw new Error(`geoip line ${lineNo}: bad IPv6 range`);
			s6[n6] = ha;
			e6[n6] = hb;
			c6[n6] = code;
			n6++;
		}
		if (n4 === 0) throw new Error("geoip data has no IPv4 ranges");
		[idx.v4Start, idx.v4End, idx.v4Code] = sortedRanges(
			s4.subarray(0, n4),
			e4.subarray(0, n4),
			c4.subarray(0, n4),
		);
		[idx.v6Start, idx.v6End, idx.v6Code] = sortedRanges(
			s6.subarray(0, n6),
			e6.subarray(0, n6),
			c6.subarray(0, n6),
		);
		return idx;
	}

	get size(): number {
		return this.v4Start.length + this.v6Start.length;
	}

	country(ip: string): string {
		const v4 = parseIPv4(ip);
		if (v4 !== null)
			return this.find(this.v4Start, this.v4End, this.v4Code, v4);
		const g = parseIPv6(ip);
		if (!g) return UNKNOWN;
		// IPv4-mapped (::ffff:a.b.c.d) addresses are looked up as IPv4.
		if (g.slice(0, 5).every((x) => x === 0) && g[5] === 0xffff)
			return this.find(
				this.v4Start,
				this.v4End,
				this.v4Code,
				(g[6] ?? 0) * 65536 + (g[7] ?? 0),
			);
		return this.find(this.v6Start, this.v6End, this.v6Code, high64(g));
	}

	private find<T extends number | bigint>(
		starts: { length: number; [i: number]: T },
		ends: { [i: number]: T },
		codes: Uint16Array,
		key: T,
	): string {
		let lo = 0;
		let hi = starts.length - 1;
		let hit = -1;
		while (lo <= hi) {
			const mid = (lo + hi) >> 1;
			if ((starts[mid] as T) <= key) {
				hit = mid;
				lo = mid + 1;
			} else hi = mid - 1;
		}
		if (hit < 0 || key > (ends[hit] as T)) return UNKNOWN;
		const c = this.codes[codes[hit] ?? -1];
		return c && c !== "ZZ" ? c : UNKNOWN;
	}
}

/** Used when no GeoIP file is configured: every address is unknown. */
export class NoGeoIp implements CountryLookup {
	country(): string {
		return UNKNOWN;
	}
}
