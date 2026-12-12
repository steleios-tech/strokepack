export type LogLevel = "debug" | "info" | "warn" | "error";

const RANK: Record<LogLevel, number> = {
	debug: 10,
	info: 20,
	warn: 30,
	error: 40,
};

export interface LogSink {
	write(line: string, level: LogLevel): void;
}

const stdSink: LogSink = {
	write(line, level) {
		(level === "warn" || level === "error"
			? process.stderr
			: process.stdout
		).write(`${line}\n`);
	},
};

/** Structured JSON logger. Never pass secrets (DATABASE_URL, passwords) as fields. */
export class Logger {
	constructor(
		private readonly module: string,
		readonly correlationId: string = crypto.randomUUID(),
		private readonly minLevel: LogLevel = (process.env.LOG_LEVEL as LogLevel) in
		RANK
			? (process.env.LOG_LEVEL as LogLevel)
			: "info",
		private readonly sink: LogSink = stdSink,
	) {}

	child(module: string): Logger {
		return new Logger(module, this.correlationId, this.minLevel, this.sink);
	}

	debug(message: string, fields?: Record<string, unknown>): void {
		this.log("debug", message, fields);
	}
	info(message: string, fields?: Record<string, unknown>): void {
		this.log("info", message, fields);
	}
	warn(message: string, fields?: Record<string, unknown>): void {
		this.log("warn", message, fields);
	}
	error(message: string, fields?: Record<string, unknown>): void {
		this.log("error", message, fields);
	}

	private log(
		level: LogLevel,
		message: string,
		fields: Record<string, unknown> = {},
	): void {
		if (RANK[level] < RANK[this.minLevel]) return;
		const entry = {
			...fields,
			timestamp: new Date().toISOString(),
			level,
			module: this.module,
			correlationId: this.correlationId,
			message,
		};
		this.sink.write(JSON.stringify(entry), level);
	}
}
