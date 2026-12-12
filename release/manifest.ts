/**
 * What the open-source release contains: an allowlist, not a blocklist. A
 * new top-level folder stays private until someone adds it here on purpose.
 *
 * Scope (decided 2026-12-12): the core stroke system only. The demo apps
 * (test_run/, survey_go_test/ and the fleet demo) and the benchmark that
 * drives them stay private.
 */
export interface ReleaseManifest {
	/** Files, or folders taken recursively, relative to the repo root. */
	include: string[];
	/** Paths (or path prefixes ending in "/") never copied, even inside an included folder. */
	exclude: string[];
	/** Folder names skipped wherever they appear (build output, caches, dependencies). */
	skipDirs: string[];
	/** Binary files allowed in the release; everything else must be UTF-8 text. */
	binaries: string[];
	/** Largest file allowed, in bytes. */
	maxFileBytes: number;
}

export const RELEASE: ReleaseManifest = {
	include: [
		"LICENSE",
		"NOTICE",
		"README.md",
		"SECURITY.md",
		"CONTRIBUTING.md",
		".gitignore",
		".env.example",
		"RELEASING.md",
		"CHANGELOG.md",
		"AUTHORS",
		"biome.json",
		"tsconfig.json",
		"bunfig.toml",
		"package.json",
		"bun.lock",
		".github/workflows/ci.yml",
		".github/CODEOWNERS",
		".github/pull_request_template.md",
		".github/ISSUE_TEMPLATE/",
		"src/",
		"config/",
		"migrations/",
		"web/",
		"docs/",
		"formal/",
		"site/",
		"server/",
		"release/",
		"bench/hilbert-order.ts",
		"bench/results/hilbert-order.json",
		"tools/strokepack/",
		"tools/sfi/",
		"tests/",
	],
	exclude: [
		// Demo-app tests and the check that keeps the app's copy in sync.
		"tests/test_run/",
		"tests/survey_go_test/",
		// Tests of the private stroke-modes benchmark harness (needs procstat).
		"tests/bench/",
		"tests/strokepack/CopiesInSync.test.ts",
		// Machine-local files.
		"release/deny.local.txt",
		"tools/sfi/php/composer.phar",
	],
	skipDirs: [
		".git",
		"node_modules",
		"target",
		".lake",
		"vendor",
		"build",
		".gradle",
		".phpunit.cache",
		"__pycache__",
		"dist",
		".state",
		".idea",
		".vscode",
	],
	binaries: [
		"tools/sfi/java/gradle/wrapper/gradle-wrapper.jar",
		"site/static/og-image.png",
	],
	maxFileBytes: 4 * 1024 * 1024,
};
