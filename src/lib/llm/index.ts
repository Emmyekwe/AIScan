import { AnthropicProvider } from "./anthropic";
import { ProviderDisabledError, type LLMProvider } from "./provider";

class NoopProvider implements LLMProvider {
  readonly id = "none";
  readonly enabled = false;
  status() {
    return "Disabled (LLM_PROVIDER is not set to anthropic). Deterministic summaries are used.";
  }
  async summarize(): Promise<never> {
    throw new ProviderDisabledError();
  }
}

let cached: LLMProvider | undefined;

export function getProvider(): LLMProvider {
  if (!cached) cached = process.env.LLM_PROVIDER === "anthropic" ? new AnthropicProvider() : new NoopProvider();
  return cached;
}

export { ProviderDisabledError };
