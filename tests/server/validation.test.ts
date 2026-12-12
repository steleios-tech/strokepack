import { describe, expect, test } from "bun:test";
import {
	isClickTarget,
	LIMITS,
	PAGE_PATH,
	referrerHost,
	validateFeedback,
} from "../../server/src/services/validation.ts";

const good = {
	topic: "evaluating",
	message: "This looks useful for our drones.",
};

describe("validateFeedback", () => {
	test("accepts the minimum and fills defaults", () => {
		const v = validateFeedback(good);
		expect(v).toEqual({
			ok: true,
			value: {
				topic: "evaluating",
				useCase: "",
				message: "This looks useful for our drones.",
				name: "",
				email: "",
				contactOk: false,
				website: "",
			},
		});
	});

	test("accepts every field, trims, lower-cases the email, keeps newlines in the message", () => {
		const v = validateFeedback({
			...good,
			message: "  line one\r\nline two  ",
			useCase: " drone fleet ",
			name: " Ana ",
			email: "Ana@Example.ORG",
			contactOk: true,
			website: "",
		});
		expect(v.ok).toBe(true);
		if (v.ok) {
			expect(v.value.message).toBe("line one\nline two");
			expect(v.value.useCase).toBe("drone fleet");
			expect(v.value.name).toBe("Ana");
			expect(v.value.email).toBe("ana@example.org");
			expect(v.value.contactOk).toBe(true);
		}
	});

	test("refuses a body that is not an object", () => {
		for (const body of [null, undefined, "text", 42, [good]])
			expect(validateFeedback(body)).toEqual({
				ok: false,
				errors: { body: "must be a JSON object" },
			});
	});

	test("refuses unknown fields (no over-posting)", () => {
		const v = validateFeedback({ ...good, status: "done", id: 1 });
		expect(v.ok).toBe(false);
		if (!v.ok)
			expect(v.errors).toEqual({
				status: "unknown field",
				id: "unknown field",
			});
	});

	test.each([undefined, "", "admin", 3, "EVALUATING"])(
		"refuses topic %p",
		(topic) => {
			const v = validateFeedback({ ...good, topic });
			expect(v.ok).toBe(false);
			if (!v.ok) expect(v.errors.topic).toContain("must be one of");
		},
	);

	test("message length: 10 and 5000 pass, 9 and 5001 fail, padding does not count", () => {
		expect(
			validateFeedback({ ...good, message: "a".repeat(LIMITS.message[0]) }).ok,
		).toBe(true);
		expect(
			validateFeedback({ ...good, message: "a".repeat(LIMITS.message[1]) }).ok,
		).toBe(true);
		for (const message of [
			"a".repeat(9),
			`   ${"a".repeat(9)}   `,
			"a".repeat(5001),
			"",
			undefined,
		]) {
			const v = validateFeedback({ ...good, message });
			expect(v.ok).toBe(false);
		}
	});

	test("message must be text without control characters; tabs are fine", () => {
		expect(validateFeedback({ ...good, message: 12345678901 }).ok).toBe(false);
		expect(
			validateFeedback({ ...good, message: "has a nul \u0000 inside it" }).ok,
		).toBe(false);
		expect(
			validateFeedback({ ...good, message: "has a bell \u0007 inside it" }).ok,
		).toBe(false);
		expect(
			validateFeedback({ ...good, message: "tab\tseparated words here" }).ok,
		).toBe(true);
	});

	test.each([
		["useCase", "a".repeat(201), "at most 200"],
		["name", "a".repeat(101), "at most 100"],
		["name", "two\nlines", "one line"],
		["name", "line separator", "one line"],
		["useCase", "carriage\rreturn", "one line"],
		["name", 5, "must be text"],
	])("refuses %p = %p", (field, value, msg) => {
		const v = validateFeedback({ ...good, [field]: value });
		expect(v.ok).toBe(false);
		if (!v.ok) expect(v.errors[field]).toContain(msg);
	});

	test("optional fields accept their maximum length", () => {
		expect(
			validateFeedback({
				...good,
				useCase: "a".repeat(200),
				name: "b".repeat(100),
			}).ok,
		).toBe(true);
	});

	test.each(["a@b.co", "first.last+tag@sub.example.org", "x_y@ex-ample.io"])(
		"accepts email %p",
		(email) => {
			expect(validateFeedback({ ...good, email }).ok).toBe(true);
		},
	);

	test.each([
		"plain",
		"@example.org",
		"a@b",
		"a@-b.org",
		"a b@example.org",
		"a@exa mple.org",
		"<a@b.org>",
		`${"a".repeat(65)}@example.org`,
		`a@${"b".repeat(250)}.org`,
	])("refuses email %p", (email) => {
		const v = validateFeedback({ ...good, email });
		expect(v.ok).toBe(false);
	});

	test("asking for a reply needs an email", () => {
		const v = validateFeedback({ ...good, contactOk: true });
		expect(v.ok).toBe(false);
		if (!v.ok) expect(v.errors.email).toBe("is needed if you want a reply");
	});

	test.each(["yes", 1, "true"])(
		"contactOk must be a boolean, not %p",
		(contactOk) => {
			const v = validateFeedback({ ...good, contactOk });
			expect(v.ok).toBe(false);
			if (!v.ok) expect(v.errors.contactOk).toBe("must be true or false");
		},
	);

	test("honeypot: a filled or non-text value is passed on so the service can drop it", () => {
		const a = validateFeedback({ ...good, website: "spam.example" });
		const b = validateFeedback({ ...good, website: 1 });
		expect(a.ok && a.value.website).toBe("spam.example");
		expect(b.ok && b.value.website).toBe("x");
	});

	test("reports several problems at once", () => {
		const v = validateFeedback({ topic: "x", message: "short", email: "bad" });
		expect(v.ok).toBe(false);
		if (!v.ok)
			expect(Object.keys(v.errors).sort()).toEqual([
				"email",
				"message",
				"topic",
			]);
	});
});

describe("PAGE_PATH", () => {
	test.each([
		"/",
		"/index.html",
		"/compare.html",
		"/docs/cli.html",
		"/docs/sfi/x.html",
	])("accepts %p", (p) => {
		expect(PAGE_PATH.test(p)).toBe(true);
	});
	test.each([
		"",
		"index.html",
		"/../x.html",
		"/a//b.html",
		"/A.html",
		"/x.php",
		"/x.html?y",
		"/x.html#y",
		"/%2e.html",
	])("refuses %p", (p) => {
		expect(PAGE_PATH.test(p)).toBe(false);
	});
});

describe("referrerHost", () => {
	test.each([
		["https://www.linkedin.com/feed/", "linkedin.com"],
		["https://lnkd.in/abc", "lnkd.in"],
		["http://news.ycombinator.com/item?id=1", "news.ycombinator.com"],
		["https://GitHub.com/x", "github.com"],
	])("%p gives %p", (ref, host) => {
		expect(referrerHost(ref, "strokepack.io")).toBe(host);
	});
	test.each([
		"",
		"not a url",
		"javascript:alert(1)",
		"file:///etc/passwd",
		"https://strokepack.io/docs/",
		"https://localhost/",
		"https://1.2.3.4/",
		42,
		`https://${"a".repeat(2100)}.com/`,
	])("drops %p", (ref) => {
		expect(referrerHost(ref, "strokepack.io")).toBe("");
	});
});

describe("isClickTarget", () => {
	test("accepts the known targets only", () => {
		for (const t of ["github", "get-started", "docs", "feedback", "download"])
			expect(isClickTarget(t)).toBe(true);
		for (const t of ["GitHub", "", "admin", 1, null])
			expect(isClickTarget(t)).toBe(false);
	});
});
