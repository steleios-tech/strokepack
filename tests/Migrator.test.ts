import { describe, expect, test } from "bun:test";
import { pendingMigrations } from "../src/infra/Migrator.ts";

describe("pendingMigrations", () => {
	test("returns unapplied migrations in order, ignoring non-sql files", () => {
		expect(
			pendingMigrations(
				["002_b.sql", "README.md", "001_a.sql"],
				new Set(["001_a.sql"]),
			),
		).toEqual(["002_b.sql"]);
	});

	test("returns nothing when all are applied", () => {
		expect(pendingMigrations(["001_a.sql"], new Set(["001_a.sql"]))).toEqual(
			[],
		);
	});

	test.each([["1_a.sql"], ["001-a.sql"], ["001_A.sql"], ["../001_a.sql"]])(
		"rejects bad name %p",
		(name) => {
			expect(() => pendingMigrations([name], new Set())).toThrow(
				/invalid migration/,
			);
		},
	);
});
