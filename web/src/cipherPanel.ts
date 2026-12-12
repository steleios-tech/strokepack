import { ValidationError } from "../../src/domain/validation.ts";
import { StrokeCipher } from "../../src/services/StrokeCipher.ts";

function byId<T extends HTMLElement>(id: string): T {
	const el = document.getElementById(id);
	if (!el) throw new Error(`missing #${id}`);
	return el as T;
}

/**
 * Encrypt / decrypt panel. Nothing here is saved: the secret text, passphrase
 * and output live only in the page, and the passphrase box is cleared on
 * request. All text goes in via value/textContent.
 */
export class CipherPanel {
	private readonly cipher = new StrokeCipher();
	private readonly secret = byId<HTMLTextAreaElement>("secret-text");
	private readonly passphrase = byId<HTMLInputElement>("passphrase");
	private readonly output = byId<HTMLTextAreaElement>("cipher-strokes");
	private readonly status = byId<HTMLParagraphElement>("cipher-status");
	private readonly buttons = [
		byId<HTMLButtonElement>("encrypt"),
		byId<HTMLButtonElement>("decrypt"),
	];

	start(): void {
		byId("encrypt").addEventListener("click", () =>
			this.run("Encrypted", async () => {
				this.output.value = await this.cipher.encrypt(
					this.secret.value,
					this.passphrase.value,
				);
			}),
		);
		byId("decrypt").addEventListener("click", () =>
			this.run("Decrypted", async () => {
				this.secret.value = await this.cipher.decrypt(
					this.output.value,
					this.passphrase.value,
				);
			}),
		);
		byId("show-passphrase").addEventListener("change", (e) => {
			this.passphrase.type = (e.currentTarget as HTMLInputElement).checked
				? "text"
				: "password";
		});
		byId("forget").addEventListener("click", () => {
			this.passphrase.value = "";
			this.secret.value = "";
			this.output.value = "";
			this.say("Cleared.", false);
		});
		byId("copy-cipher").addEventListener("click", async (e) => {
			const button = e.currentTarget as HTMLButtonElement;
			try {
				await navigator.clipboard.writeText(this.output.value);
				button.textContent = "Copied";
			} catch {
				button.textContent = "Select and copy";
			}
			setTimeout(() => {
				button.textContent = "Copy";
			}, 1200);
		});
	}

	private async run(done: string, work: () => Promise<void>): Promise<void> {
		for (const b of this.buttons) b.disabled = true;
		this.say("Working: deriving the key takes a moment…", false);
		const start = performance.now();
		try {
			await work();
			this.say(
				`${done} in ${Math.round(performance.now() - start)} ms.`,
				false,
			);
		} catch (error) {
			if (!(error instanceof ValidationError)) {
				this.say("Something went wrong. Nothing was changed.", true);
				throw error;
			}
			this.say(error.message, true);
		} finally {
			for (const b of this.buttons) b.disabled = false;
		}
	}

	private say(message: string, isError: boolean): void {
		this.status.textContent = message;
		this.status.classList.toggle("text-signal", isError);
		this.status.classList.toggle("text-mute", !isError);
	}
}
