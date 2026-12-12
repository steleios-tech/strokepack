import { describe, expect, test } from "bun:test";
import {
	GeoIpIndex,
	NoGeoIp,
	parseIPv4,
	parseIPv6,
	UNKNOWN,
} from "../../server/src/services/GeoIp.ts";

const CSV = [
	"0.0.0.0,0.255.255.255,ZZ",
	"1.0.0.0,1.0.0.255,AU",
	"1.0.1.0,1.0.3.255,CN",
	"8.8.8.0,8.8.8.255,US",
	"81.2.69.0,81.2.69.255,GB",
	"2001:200::,2001:200:ffff:ffff:ffff:ffff:ffff:ffff,JP",
	"2a00:1450::,2a00:1450:ffff:ffff:ffff:ffff:ffff:ffff,IE",
	"",
].join("\n");

describe("parseIPv4", () => {
	test("parses dotted quads", () => {
		expect(parseIPv4("0.0.0.0")).toBe(0);
		expect(parseIPv4("1.2.3.4")).toBe(0x01020304);
		expect(parseIPv4("255.255.255.255")).toBe(0xffffffff);
	});
	test.each([
		"",
		"1.2.3",
		"1.2.3.4.5",
		"256.1.1.1",
		"01.2.3.4",
		"1.2.3.-4",
		"a.b.c.d",
		" 1.2.3.4",
		"1.2.3.4 ",
	])("refuses %p", (s) => {
		expect(parseIPv4(s)).toBeNull();
	});
});

describe("parseIPv6", () => {
	test("parses full, compressed and IPv4-tailed forms", () => {
		expect(parseIPv6("2001:db8:0:0:0:0:0:1")).toEqual([
			0x2001, 0xdb8, 0, 0, 0, 0, 0, 1,
		]);
		expect(parseIPv6("2001:db8::1")).toEqual([0x2001, 0xdb8, 0, 0, 0, 0, 0, 1]);
		expect(parseIPv6("::")).toEqual([0, 0, 0, 0, 0, 0, 0, 0]);
		expect(parseIPv6("::1")).toEqual([0, 0, 0, 0, 0, 0, 0, 1]);
		expect(parseIPv6("::ffff:1.2.3.4")).toEqual([
			0, 0, 0, 0, 0, 0xffff, 0x0102, 0x0304,
		]);
	});
	test.each([
		"",
		":::",
		"1::2::3",
		"12345::",
		"g::1",
		"1:2:3:4:5:6:7:8:9",
		"1:2:3:4:5:6:7",
		"::ffff:1.2.3.999",
		"1.2.3.4",
	])("refuses %p", (s) => {
		expect(parseIPv6(s)).toBeNull();
	});
});

describe("GeoIpIndex", () => {
	const idx = GeoIpIndex.fromCsv(CSV);

	test("counts its ranges", () => {
		expect(idx.size).toBe(7);
	});

	test.each([
		["1.0.0.1", "AU"],
		["1.0.0.255", "AU"],
		["1.0.2.9", "CN"],
		["8.8.8.8", "US"],
		["81.2.69.160", "GB"],
		["::ffff:8.8.8.8", "US"],
		["2001:200::1", "JP"],
		["2a00:1450:4009:81e::200e", "IE"],
	])("%p is in %p", (ip, cc) => {
		expect(idx.country(ip)).toBe(cc);
	});

	test.each([
		"0.1.2.3",
		"1.0.4.0",
		"9.9.9.9",
		"255.255.255.255",
		"::1",
		"2001:db8::1",
		"not-an-ip",
		"",
		"1.2.3",
	])("%p is unknown", (ip) => {
		expect(idx.country(ip)).toBe(UNKNOWN);
	});

	test("finds ranges whatever order the file lists them in", () => {
		const shuffled = GeoIpIndex.fromCsv(
			"8.8.8.0,8.8.8.255,US\n1.0.0.0,1.0.0.255,AU\n",
		);
		expect(shuffled.country("1.0.0.7")).toBe("AU");
		expect(shuffled.country("8.8.8.7")).toBe("US");
	});

	test.each([
		["1.0.0.0,1.0.0.255", "expected start,end,CC"],
		["1.0.0.0,1.0.0.255,AU,extra", "expected start,end,CC"],
		["1.0.0.0,1.0.0.255,au", "expected start,end,CC"],
		["1.0.0.0,1.0.0.255,AUS", "expected start,end,CC"],
		["1.0.0.9,1.0.0.1,AU", "bad IPv4 range"],
		["1.0.0.0,::1,AU", "bad IPv4 range"],
		["2001::,2000::,JP\n1.0.0.0,1.0.0.1,AU", "bad IPv6 range"],
		["x,y,AU", "bad address"],
		["2001:200::,2001:200::ffff,JP", "no IPv4 ranges"],
		["", "no IPv4 ranges"],
	])("refuses %p", (csv, msg) => {
		expect(() => GeoIpIndex.fromCsv(csv)).toThrow(msg);
	});
});

test("NoGeoIp always answers ZZ", () => {
	expect(new NoGeoIp().country()).toBe("ZZ");
});
