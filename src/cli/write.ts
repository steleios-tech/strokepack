import { ValidationError } from "../domain/validation.ts";
import { StrokeWriter } from "../services/StrokeWriter.ts";

// Usage: bun run write "hello"      -> stroke script
//        bun run read  "|\/|/ ..."  -> text
const [mode, ...rest] = process.argv.slice(2);
const input = rest.join(" ");
const writer = new StrokeWriter();
try {
	if (mode === "write") {
		process.stdout.write(`${writer.write(input)}\n`);
	} else if (mode === "read") {
		process.stdout.write(`${writer.read(input)}\n`);
	} else {
		throw new ValidationError('usage: write.ts <write|read> "<text>"');
	}
} catch (error) {
	process.stderr.write(
		`${error instanceof Error ? error.message : String(error)}\n`,
	);
	process.exitCode = 1;
}
