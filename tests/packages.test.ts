import { describe, expect, test } from "bun:test";

const read = (path: string) =>
	Bun.file(new URL(`../${path}`, import.meta.url)).text();

const CRATES = ["tools/strokepack", "tools/sfi-v3/rust"];
const NPM = "tools/sfi-v3/typescript";
const PYTHON = "tools/sfi-v3/python";

interface Manifest {
	readonly name: string;
	readonly version: string;
	readonly [field: string]: unknown;
}
const npm = JSON.parse(await read(`${NPM}/package.json`)) as Manifest;
const python = (
	Bun.TOML.parse(await read(`${PYTHON}/pyproject.toml`)) as {
		project: Manifest;
	}
).project;
const crates = await Promise.all(
	CRATES.map(
		async (folder) =>
			(
				Bun.TOML.parse(await read(`${folder}/Cargo.toml`)) as {
					package: Manifest;
				}
			).package,
	),
);

describe("packages", () => {
	test("all have the version of the newest changelog entry", async () => {
		const changelog = await read("CHANGELOG.md");
		const version = /^## (\d+\.\d+\.\d+) /m.exec(changelog)?.[1];
		const pom = await read("tools/sfi-v3/java/pom.xml");
		const java = /<version>([^<]+)<\/version>/.exec(pom)?.[1];
		expect(version).toBeString();
		expect([
			npm.version,
			python.version,
			...crates.map((c) => c.version),
			java,
		]).toEqual(Array(5).fill(version));
		// The publishing workflow passes the version of the signed tag.
		expect(process.env.PACKAGE_VERSION ?? version).toBe(version as string);
	});

	test("have the names the documentation gives", () => {
		expect([npm.name, python.name, ...crates.map((c) => c.name)]).toEqual([
			"strokepack-sfi",
			"strokepack-sfi",
			"strokepack",
			"strokepack-sfi",
		]);
	});

	test("each contain the same licence", async () => {
		const licence = await read("LICENSE");
		for (const folder of [...CRATES, NPM, PYTHON]) {
			expect(await read(`${folder}/LICENSE`)).toBe(licence);
		}
	});

	test("npm installs nothing else and runs no code while installing", () => {
		for (const field of [
			"scripts",
			"dependencies",
			"optionalDependencies",
			"peerDependencies",
		]) {
			expect(npm).not.toHaveProperty(field);
		}
	});

	test("have descriptions whose links work outside the repository", async () => {
		for (const folder of [...CRATES, NPM, PYTHON]) {
			const links = [
				...(await read(`${folder}/README.md`)).matchAll(/\]\(([^)]+)\)/g),
			];
			expect(links.length).toBeGreaterThan(0);
			for (const [, link] of links) expect(link).toStartWith("https://");
		}
	});
});
