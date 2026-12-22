import { redactText } from "@/lib/security/redact";
import type { RawFinding, Rule, RuleMeta, ScanContext } from "../types";

export function defineRule<C extends ScanContext>(meta: RuleMeta, check: (ctx: C) => RawFinding[]): Rule<C> {
  return { meta, check };
}

export function lineOf(content: string, index: number): number {
  let line = 1;
  for (let i = 0; i < index && i < content.length; i++) if (content.charCodeAt(i) === 10) line++;
  return line;
}

/** One-line, redacted, length-capped excerpt around an index. */
export function excerpt(content: string, index: number, radius = 90): string {
  const start = Math.max(0, content.lastIndexOf("\n", index) + 1, index - radius);
  let end = content.indexOf("\n", index);
  if (end === -1 || end - index > radius) end = Math.min(content.length, index + radius);
  const text = content.slice(start, end).trim().replace(/\s+/g, " ");
  return redactText(text.length > 220 ? `${text.slice(0, 220)}…` : text);
}

/** Every match of a global regex as {index, match}. */
export function allMatches(content: string, re: RegExp): Array<{ index: number; match: RegExpMatchArray }> {
  const flags = re.flags.includes("g") ? re.flags : `${re.flags}g`;
  const global = new RegExp(re.source, flags);
  return [...content.matchAll(global)].map((m) => ({ index: m.index ?? 0, match: m }));
}

/** Text from `index` forward until `lines` lines have passed (call-site window). */
export function windowAfter(content: string, index: number, lines = 25): string {
  let end = index;
  for (let n = 0; n < lines && end !== -1; n++) end = content.indexOf("\n", end + 1);
  return content.slice(index, end === -1 ? content.length : end);
}

export const LLM_CALL =
  /(chat\.completions\.create|responses\.create|messages\.create|messages\.stream|messages\.parse|generateContent|generate_content|generateText|streamText|generateObject|streamObject|ChatOpenAI|ChatAnthropic|ChatGoogleGenerativeAI|litellm\.completion|\bcompletion\(|\.invoke\(|\.ainvoke\(|new OpenAI\(|new Anthropic\(|OpenAI\(|Anthropic\(|ollama\.chat)/;

export const LLM_ISH =
  /(completion|choices|llm|gpt|claude|openai|anthropic|gemini|aiRes|ai_res|modelOut|model_out|generated|generation|assistant|output_text|outputText|reply|answer|\.content\b|\.text\b|parsed_output)/i;

export const USER_INPUT =
  /(req\.|request\.|body|query|params|searchParams|formData|input|user|message|prompt|args\b|argv|payload|event\.)/i;

export function hasLlmUsage(content: string): boolean {
  return LLM_CALL.test(content);
}
