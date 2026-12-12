import { describe, expect, test } from "bun:test";
import { HOSTED_HEADERS, renderHeadersFile } from "../../site/src/HostHeaders";
import { SECURITY_HEADERS } from "../../site/src/StaticServer";

describe("hosted headers", () => {
	test("keep every preview-server header and add HSTS without preload", () => {
		for (const [k, v] of Object.entries(SECURITY_HEADERS))
			expect(HOSTED_HEADERS[k]).toBe(v);
		expect(HOSTED_HEADERS["Strict-Transport-Security"]).toBe(
			"max-age=63072000; includeSubDomains",
		);
		expect(HOSTED_HEADERS["Strict-Transport-Security"]).not.toContain(
			"preload",
		);
	});

	test("render a _headers file for every path", () => {
		const out = renderHeadersFile({ "X-A": "1", "X-B": "two words" });
		expect(out).toBe("/*\n  X-A: 1\n  X-B: two words\n");
		const real = renderHeadersFile(HOSTED_HEADERS);
		expect(real.startsWith("/*\n")).toBe(true);
		expect(real).toContain("  Content-Security-Policy: default-src 'none';");
		expect(real).toContain("frame-ancestors 'none'");
	});

	test.each([
		[{ "Bad Name": "x" }, "invalid header name"],
		[{ "X-A": "line\nX-Evil: 1" }, "invalid value"],
		[{ "X-A": "cr\rx" }, "invalid value"],
		[{ "X-A": "" }, "invalid value"],
		[{ "": "x" }, "invalid header name"],
		[{}, "no headers"],
	])("refuses %p", (headers, message) => {
		expect(() => renderHeadersFile(headers as Record<string, string>)).toThrow(
			message,
		);
	});
});
