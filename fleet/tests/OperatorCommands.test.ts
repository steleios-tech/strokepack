import { describe, expect, test } from "bun:test";
import { generateKeyPairSync } from "node:crypto";
import {
	CommandAuthorizer,
	CommandError,
	InMemoryCommandLog,
	MAX_COMMAND_BYTES,
	POLICY,
	validCommand,
	verifyCommandLog,
} from "../server/OperatorCommands.ts";
import { command, directory, operator, signed } from "./helpers.ts";

/**
 * Operator commands: the fleet's command-and-control path. Every command
 * must be ML-DSA-87 signed by enough distinct, active operators of the
 * right role, fresh, and never seen before; every attempt is logged.
 */
const admin1 = operator("ada", "admin");
const admin2 = operator("grace", "admin");
const op1 = operator("linus", "operator");
const op2 = operator("ken", "operator");
const viewer = operator("vera", "viewer");
const gone = operator("old-admin", "admin", false);

const setup = () => {
	const log = new InMemoryCommandLog();
	const auth = new CommandAuthorizer(
		directory([admin1, admin2, op1, op2, viewer, gone]),
		log,
	);
	return { log, auth };
};
const reason = (fn: () => unknown) => {
	try {
		fn();
		return "accepted";
	} catch (e) {
		return e instanceof CommandError ? e.reason : `untyped: ${e}`;
	}
};

describe("validCommand", () => {
	test("accepts each kind with its own arguments", () => {
		const cases = [
			command("rollout_start", { release: 2 }),
			command("rollout_pause", { release: 2 }),
			command("rollout_stop", { release: 2 }),
			command("revoke", { deviceId: "edge-001" }),
			command("unblock", { deviceId: "edge-001" }),
			command("update_device", {
				deviceId: "edge-001",
				hashes: "sha384",
				minHash: "sha384",
				profile: "keyfile",
			}),
			command("enrol", {
				deviceId: "edge-001",
				publicKey: "QUJD",
				hashes: "sha384,sha512",
				minHash: "sha512",
				profile: "hardware",
			}),
		];
		for (const c of cases) expect(validCommand(c)).toEqual(c);
	});

	test.each<[string, unknown]>([
		["null", null],
		[
			"an unknown kind",
			{ ...command("revoke", { deviceId: "edge-001" }), kind: "wipe" },
		],
		[
			"a short id",
			{ ...command("revoke", { deviceId: "edge-001" }), id: "ab" },
		],
		["a bad device id", command("revoke", { deviceId: "../etc" })],
		["a missing argument", command("revoke", {})],
		[
			"an extra argument",
			command("revoke", { deviceId: "edge-001", force: 1 }),
		],
		["release 0", command("rollout_start", { release: 0 })],
		["a release as text", command("rollout_start", { release: "2" })],
		[
			"SHA-256 capabilities",
			command("update_device", {
				deviceId: "edge-001",
				hashes: "sha256",
				minHash: "sha384",
				profile: "hardware",
			}),
		],
		[
			"a lifetime over 15 minutes",
			command("rollout_stop", { release: 1 }, new Date(), 16 * 60_000),
		],
		[
			"expiry before issue",
			command("rollout_stop", { release: 1 }, new Date(), -1000),
		],
		[
			"an extra field",
			{ ...command("revoke", { deviceId: "edge-001" }), note: "x" },
		],
	])("refuses %s", (_, c) => {
		expect(() => validCommand(c)).toThrow(CommandError);
	});
});

describe("CommandAuthorizer", () => {
	test("two admins revoke a device; one admin is not enough", () => {
		const { auth, log } = setup();
		const c = command("revoke", { deviceId: "edge-007" });
		expect(reason(() => auth.authorize(signed(c, admin1)))).toBe(
			"needs_approval",
		);
		const ok = auth.authorize(signed(c, admin2, admin1));
		expect(ok.approvers).toEqual(["ada", "grace"]);
		// The same command again: refused, it already ran.
		expect(reason(() => auth.authorize(signed(c, admin1, admin2)))).toBe(
			"replay",
		);
		expect(log.entries().map((e) => [e.accepted, e.reason])).toEqual([
			[false, "needs_approval"],
			[true, "accepted"],
			[false, "replay"],
		]);
		expect(verifyCommandLog(log.entries())).toBe(true);
	});

	test("one operator can always stop or pause a rollout", () => {
		const { auth } = setup();
		for (const kind of ["rollout_stop", "rollout_pause"] as const) {
			expect(POLICY[kind].approvals).toBe(1);
			expect(
				auth.authorize(signed(command(kind, { release: 3 }), op1)).approvers,
			).toEqual(["linus"]);
		}
		// Starting one needs two.
		const start = command("rollout_start", { release: 3 });
		expect(reason(() => auth.authorize(signed(start, op1)))).toBe(
			"needs_approval",
		);
		expect(auth.authorize(signed(start, op1, op2)).approvers).toHaveLength(2);
	});

	test.each([
		[
			"a viewer",
			() => signed(command("rollout_stop", { release: 1 }), viewer),
			"forbidden",
		],
		[
			"operators revoking",
			() => signed(command("revoke", { deviceId: "edge-001" }), op1, op2),
			"forbidden",
		],
		[
			"an inactive admin",
			() => signed(command("revoke", { deviceId: "edge-001" }), admin1, gone),
			"unknown_operator",
		],
		[
			"an unknown operator",
			() =>
				signed(
					command("rollout_stop", { release: 1 }),
					operator("mallory", "admin"),
				),
			"unknown_operator",
		],
		[
			"one admin signing twice",
			() => signed(command("revoke", { deviceId: "edge-001" }), admin1, admin1),
			"duplicate_approver",
		],
		[
			"an expired command",
			() =>
				signed(
					command(
						"rollout_stop",
						{ release: 1 },
						new Date(Date.now() - 10 * 60_000),
					),
					op1,
				),
			"expired",
		],
		[
			"a command from the future",
			() =>
				signed(
					command(
						"rollout_stop",
						{ release: 1 },
						new Date(Date.now() + 10 * 60_000),
					),
					op1,
				),
			"stale",
		],
		["not JSON", () => "{{", "invalid"],
		["an oversized body", () => "x".repeat(MAX_COMMAND_BYTES + 1), "too_large"],
		[
			"no approvals",
			() =>
				JSON.stringify({
					command: command("rollout_stop", { release: 1 }),
					approvals: [],
				}),
			"invalid",
		],
	])("refuses %s", (_, body, why) => {
		const { auth, log } = setup();
		expect(reason(() => auth.authorize(body()))).toBe(why);
		expect(log.entries().at(-1)?.accepted).toBe(false);
	});

	test("a signature over another command, or an edited command, fails", () => {
		const { auth } = setup();
		const c = command("rollout_stop", { release: 4 });
		const body = JSON.parse(signed(c, op1));
		body.command.args.release = 5;
		expect(reason(() => auth.authorize(JSON.stringify(body)))).toBe(
			"bad_signature",
		);
		const other = JSON.parse(
			signed(command("rollout_stop", { release: 4 }), op1),
		);
		body.command.args.release = 4;
		body.approvals = other.approvals;
		expect(reason(() => auth.authorize(JSON.stringify(body)))).toBe(
			"bad_signature",
		);
	});

	test("operators sign with ML-DSA-87 only", () => {
		const ed = generateKeyPairSync("ed25519");
		const legacy = { ...op1, operatorId: "legacy", publicKey: ed.publicKey };
		const auth = new CommandAuthorizer(
			directory([legacy]),
			new InMemoryCommandLog(),
		);
		const c = command("rollout_stop", { release: 1 });
		expect(
			reason(() =>
				auth.authorize(signed(c, { ...legacy, privateKey: ed.privateKey })),
			),
		).toBe("key_not_allowed");
	});

	test("the command log shows any edit", () => {
		const { auth, log } = setup();
		auth.authorize(signed(command("rollout_stop", { release: 1 }), op1));
		auth.authorize(signed(command("rollout_pause", { release: 2 }), op2));
		const entries = log.entries().map((e) => ({ ...e }));
		expect(verifyCommandLog(entries)).toBe(true);
		(entries[0] as { approvers: string[] }).approvers = ["someone-else"];
		expect(verifyCommandLog(entries)).toBe(false);
		expect(verifyCommandLog(log.entries().slice(1))).toBe(false);
	});
});
