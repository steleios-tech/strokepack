// Minimal typings for the parts of Prism the site build uses (Prism ships no
// types, and @types/prismjs would be one more dependency for three members).
declare module "prismjs" {
	export type Grammar = Record<string, unknown>;
	interface PrismApi {
		languages: Record<string, Grammar | undefined>;
		highlight(text: string, grammar: Grammar, language: string): string;
	}
	const Prism: PrismApi;
	export default Prism;
}

declare module "prismjs/components/index.js" {
	function loadLanguages(languages: string[]): void;
	export default loadLanguages;
}
