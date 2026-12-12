/**
 * Counts unique visitors without cookies and without storing IP addresses.
 * The key is HMAC-SHA256(daily salt, ip | user agent), where the daily salt is
 * HMAC-SHA256(secret, date). Salts are derived, never stored, so yesterday's
 * hashes cannot be recomputed into today's, and a hash on its own reveals
 * nothing without the secret.
 */
export class VisitorHasher {
	constructor(private readonly secret: Uint8Array) {
		if (secret.length < 32)
			throw new Error("visitor secret must be at least 32 bytes");
	}

	hash(day: string, ip: string, userAgent: string): string {
		if (!/^\d{4}-\d{2}-\d{2}$/.test(day)) throw new Error(`bad day: ${day}`);
		const salt = new Bun.CryptoHasher("sha256", this.secret)
			.update(`visitor-salt:${day}`)
			.digest();
		return new Bun.CryptoHasher("sha256", salt)
			.update(`${ip}|${userAgent.slice(0, 512)}`)
			.digest("hex");
	}
}

/** "YYYY-MM-DD" in UTC. */
export function utcDay(d: Date): string {
	return d.toISOString().slice(0, 10);
}
