import {
	generateKeyPairSync,
	type KeyObject,
	randomBytes,
	sign,
} from "node:crypto";
import {
	type Command,
	type CommandArgs,
	type CommandKind,
	canonicalCommand,
	type Operator,
	type Role,
} from "../server/OperatorCommands.ts";

/** ML-DSA-87 key pairs (the CNSA 2.0 signature algorithm). */
export const pqKeys = () => generateKeyPairSync("ml-dsa-87" as "ed25519");

export interface TestOperator extends Operator {
	privateKey: KeyObject;
}

export function operator(
	operatorId: string,
	role: Role,
	active = true,
): TestOperator {
	const { publicKey, privateKey } = pqKeys();
	return { operatorId, role, active, publicKey, privateKey };
}

export function directory(ops: readonly Operator[]): Map<string, Operator> {
	return new Map(ops.map((o) => [o.operatorId, o]));
}

export function command(
	kind: CommandKind,
	args: CommandArgs,
	now: Date = new Date(),
	lifetimeMs = 5 * 60_000,
): Command {
	return {
		v: 1,
		id: randomBytes(32).toString("hex"),
		kind,
		args,
		issuedAt: now.toISOString(),
		expiresAt: new Date(now.getTime() + lifetimeMs).toISOString(),
	};
}

/** The signed command body, approved by each of `by`. */
export function signed(cmd: Command, ...by: TestOperator[]): string {
	return JSON.stringify({
		command: cmd,
		approvals: by.map((o) => ({
			operatorId: o.operatorId,
			signature: sign(null, canonicalCommand(cmd), o.privateKey).toString(
				"base64",
			),
		})),
	});
}

/** A device public key as the enrol command carries it (SPKI DER, base64). */
export const spki = (k: KeyObject) =>
	k.export({ type: "spki", format: "der" }).toString("base64");
