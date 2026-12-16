import type { Plane } from "../../domain/types.ts";
import {
	formatCodePoint,
	isScalarValue,
	MAX_CODE_POINT,
} from "../../domain/unicode.ts";
import { ValidationError } from "../../domain/validation.ts";
import {
	ScriptPlaneResolver,
	scriptContextFor,
} from "../ScriptPlaneResolver.ts";
import { validateWord } from "../WordEmbeddingService.ts";

/** 46 language planes and 3 shared ones; address_fits is proved for this many. */
export const PLANE_COUNT = 49;
/** Code points per plane: an address is plane * PLANE_STRIDE + code point. */
export const PLANE_STRIDE = MAX_CODE_POINT + 1;

/**
 * Integer donut coordinates. Around the ring is the plane (its index, not its
 * angle); around the tube is the character. The pair is kept as one integer
 * below 2^26, and it converts back exactly
 * (formal/Formal/Limits.lean: address_roundtrip, address_fits).
 */
export class DonutCoordinates {
	private readonly indexOf: ReadonlyMap<string, number>;
	private readonly resolvers = new Map<string, ScriptPlaneResolver>();

	constructor(private readonly planes: readonly Plane[]) {
		if (planes.length !== PLANE_COUNT) {
			throw new ValidationError(
				`donut coordinates need ${PLANE_COUNT} planes, got ${planes.length}`,
			);
		}
		this.indexOf = new Map(planes.map((p, i) => [p.code, i]));
		if (this.indexOf.size !== PLANE_COUNT) {
			throw new ValidationError("plane codes must be unique");
		}
	}

	static address(plane: number, codePoint: number): number {
		if (!Number.isInteger(plane) || plane < 0 || plane >= PLANE_COUNT) {
			throw new ValidationError(`plane must be 0-${PLANE_COUNT - 1}`);
		}
		if (!isScalarValue(codePoint)) {
			throw new ValidationError(
				`${String(codePoint)} is not a Unicode scalar value`,
			);
		}
		return plane * PLANE_STRIDE + codePoint;
	}

	/** Inverse of `address`; refuses integers that are no character's address. */
	static locate(address: number): { plane: number; codePoint: number } {
		if (
			!Number.isInteger(address) ||
			address < 0 ||
			address >= PLANE_COUNT * PLANE_STRIDE
		) {
			throw new ValidationError(`${String(address)} is not a donut address`);
		}
		const codePoint = address % PLANE_STRIDE;
		if (!isScalarValue(codePoint)) {
			throw new ValidationError(
				`${formatCodePoint(codePoint)} is not a Unicode scalar value`,
			);
		}
		return { plane: Math.floor(address / PLANE_STRIDE), codePoint };
	}

	/**
	 * A word's addresses, one per character. Script picks the plane, as in
	 * ScriptPlaneResolver; `latinLanguage` is used for Latin letters and
	 * ASCII digits, whose script does not name a language.
	 */
	wordAddresses(word: string, latinLanguage: string): number[] {
		const text = validateWord(word);
		const resolver = this.resolverFor(text, latinLanguage);
		return [...text].map((ch) => {
			const cp = ch.codePointAt(0) as number;
			const plane = this.indexOf.get(resolver.planeFor(cp).code) as number;
			return DonutCoordinates.address(plane, cp);
		});
	}

	private resolverFor(text: string, language: string): ScriptPlaneResolver {
		const context = scriptContextFor(text);
		const { han, arabic, cyrillic } = context;
		const key = [language, han, arabic, cyrillic].join(" ");
		let resolver = this.resolvers.get(key);
		if (!resolver) {
			// Throws for an unknown language, so only valid keys are cached.
			resolver = new ScriptPlaneResolver(this.planes, language, context);
			this.resolvers.set(key, resolver);
		}
		return resolver;
	}
}
