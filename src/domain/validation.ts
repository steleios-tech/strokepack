import type { LanguageInput } from "./types.ts";

export class ValidationError extends Error {
	override readonly name = "ValidationError";
}

export const MAX_LANGUAGES = 64;
const LANGUAGE_CODE = /^[a-z]{2,3}$/;
const MAX_NAME_LENGTH = 64;

/** Validates untrusted language config. Only `code` and `name` are kept. */
export function validateLanguages(input: unknown): LanguageInput[] {
	if (!Array.isArray(input)) {
		throw new ValidationError("languages must be an array");
	}
	if (input.length === 0) {
		throw new ValidationError("at least one language is required");
	}
	if (input.length > MAX_LANGUAGES) {
		throw new ValidationError(`at most ${MAX_LANGUAGES} languages are allowed`);
	}

	const seen = new Set<string>();
	return input.map((item: unknown, index) => {
		if (typeof item !== "object" || item === null || Array.isArray(item)) {
			throw new ValidationError(`languages[${index}] must be an object`);
		}
		const { code, name } = item as Record<string, unknown>;
		if (typeof code !== "string" || !LANGUAGE_CODE.test(code)) {
			throw new ValidationError(
				`languages[${index}].code must be 2-3 lowercase letters`,
			);
		}
		if (typeof name !== "string") {
			throw new ValidationError(`languages[${index}].name must be a string`);
		}
		const trimmed = name.trim();
		if (trimmed.length === 0 || trimmed.length > MAX_NAME_LENGTH) {
			throw new ValidationError(
				`languages[${index}].name must be 1-${MAX_NAME_LENGTH} characters`,
			);
		}
		if (seen.has(code)) {
			throw new ValidationError(`duplicate language code: ${code}`);
		}
		seen.add(code);
		return { code, name: trimmed };
	});
}
