/** The records `collect.ts` writes and `render.ts` reads. */

export type Platform = "windows" | "linux";

export interface TestResult {
	/** `<suite group>::<test name>`, as the runner names it. */
	id: string;
	status: "pass" | "fail" | "skip";
}

export interface Gate {
	name: string;
	command: string;
	ok: boolean;
	ms: number;
	/** The end of the output, only when the gate failed. */
	tail: string;
}

export interface LeanCheck {
	sorryFiles: string[];
	axioms: { theorem: string; axioms: string[] }[];
	onlyStandardAxioms: boolean;
}

export interface Suite {
	name: string;
	language: string;
	command: string;
	exitCode: number;
	ms: number;
	passed: number;
	failed: number;
	skipped: number;
	ok: boolean;
	/** Why the suite could not run here, when it did not. */
	notRun?: string;
	tests: TestResult[];
	tail: string;
	lean?: LeanCheck;
}

export interface RunRecord {
	platform: Platform;
	os: string;
	started: string;
	finished: string;
	fingerprint: { sha256: string; files: number };
	tools: Record<string, string>;
	gates: Gate[];
	suites: Suite[];
}
