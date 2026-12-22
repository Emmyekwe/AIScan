/**
 * Secret detectors shared by redaction (never store/log them) and by the
 * scanner rules (report them). Order matters: more specific vendors first so
 * an Anthropic key is not labelled as a generic "sk-" OpenAI key.
 */
export interface SecretPattern {
  id: string;
  label: string;
  /** Must be a global regex. Capture group 1, when present, is the secret part. */
  regex: RegExp;
}

export const SECRET_PATTERNS: SecretPattern[] = [
  { id: "private_key", label: "Private key block", regex: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----[\s\S]*?(?:-----END (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----|$)/g },
  { id: "anthropic_key", label: "Anthropic API key", regex: /\bsk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_-]{20,}/g },
  { id: "openai_key", label: "OpenAI API key", regex: /\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}(?<!sk-ant-[A-Za-z0-9_-]*)/g },
  { id: "aws_access_key", label: "AWS access key ID", regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g },
  { id: "google_api_key", label: "Google API key", regex: /\bAIza[0-9A-Za-z_-]{35}\b/g },
  { id: "github_token", label: "GitHub token", regex: /\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})\b/g },
  { id: "stripe_key", label: "Stripe secret key", regex: /\b(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{16,}\b/g },
  { id: "slack_token", label: "Slack token", regex: /\bxox[abposr]-[0-9A-Za-z-]{10,}\b/g },
  { id: "huggingface_token", label: "Hugging Face token", regex: /\bhf_[A-Za-z0-9]{30,}\b/g },
  { id: "jwt", label: "JSON Web Token", regex: /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/g },
  {
    id: "auth_header",
    label: "Authorization header value",
    regex: /\b(?:authorization|proxy-authorization)\b["']?\s*[:=]\s*["']?((?:Bearer|Basic|Token)\s+[A-Za-z0-9._~+/=-]{8,})/gi,
  },
  {
    id: "generic_secret",
    label: "Hard-coded credential",
    regex: /\b(?:[A-Za-z0-9_]*(?:api[_-]?key|secret|token|passwd|password|access[_-]?key)[A-Za-z0-9_]*)["']?\s*[:=]\s*["'`]([^"'`\s]{12,})["'`]/gi,
  },
];

/** Shannon entropy in bits per character. */
export function shannonEntropy(value: string): number {
  if (!value) return 0;
  const counts = new Map<string, number>();
  for (const ch of value) counts.set(ch, (counts.get(ch) ?? 0) + 1);
  let entropy = 0;
  for (const n of counts.values()) {
    const p = n / value.length;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

const PLACEHOLDER = /^(?:x+|\*+|your[_-]?.*|changeme|change-me.*|placeholder|example.*|dummy.*|test|<.*>|\.\.\.)$/i;

/** Generic matches are noisy; require real entropy and reject placeholders. */
export function isLikelyRealSecret(patternId: string, secret: string): boolean {
  if (patternId !== "generic_secret") return true;
  if (PLACEHOLDER.test(secret)) return false;
  if (/^process\.env|^os\.environ|^env\(|\$\{/.test(secret)) return false;
  return shannonEntropy(secret) >= 3.3;
}

export interface SecretMatch {
  patternId: string;
  label: string;
  /** Full matched text. */
  match: string;
  /** The secret itself (capture group 1 or the full match). */
  secret: string;
  index: number;
}

export function findSecrets(text: string): SecretMatch[] {
  const results: SecretMatch[] = [];
  const taken: Array<[number, number]> = [];
  for (const pattern of SECRET_PATTERNS) {
    pattern.regex.lastIndex = 0;
    for (const m of text.matchAll(pattern.regex)) {
      const secret = m[1] ?? m[0];
      const start = (m.index ?? 0) + m[0].indexOf(secret);
      const end = start + secret.length;
      if (taken.some(([s, e]) => start < e && end > s)) continue;
      if (!isLikelyRealSecret(pattern.id, secret)) continue;
      taken.push([start, end]);
      results.push({ patternId: pattern.id, label: pattern.label, match: m[0], secret, index: start });
    }
  }
  return results.sort((a, b) => a.index - b.index);
}
