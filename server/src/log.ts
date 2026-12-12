/** Structured JSON logging: one line per event, ISO 8601 UTC time, never secrets or personal data. */
export type Level = "debug" | "info" | "warn" | "error";

export interface Logger {
	log(level: Level, msg: string, fields?: Record<string, unknown>): void;
}

export class JsonLogger implements Logger {
	constructor(
		private readonly module: string,
		private readonly minLevel: Level = "info",
		private readonly write: (line: string) => void = (l) => console.log(l),
	) {}

	log(level: Level, msg: string, fields: Record<string, unknown> = {}): void {
		const order: Level[] = ["debug", "info", "warn", "error"];
		if (order.indexOf(level) < order.indexOf(this.minLevel)) return;
		this.write(
			JSON.stringify({
				time: new Date().toISOString(),
				level,
				module: this.module,
				msg,
				...fields,
			}),
		);
	}
}

/** A logger that keeps lines in memory, for tests. */
export class MemoryLogger implements Logger {
	readonly lines: {
		level: Level;
		msg: string;
		fields: Record<string, unknown>;
	}[] = [];
	log(level: Level, msg: string, fields: Record<string, unknown> = {}): void {
		this.lines.push({ level, msg, fields });
	}
}
