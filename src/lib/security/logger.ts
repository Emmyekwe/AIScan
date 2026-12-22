import { redactDeep, redactText } from "./redact";

type Level = "debug" | "info" | "warn" | "error";

/**
 * Structured logger. Every message and field passes through redaction, so a
 * caller that accidentally logs a header bag or request body cannot leak it.
 */
function emit(level: Level, msg: string, fields?: Record<string, unknown>) {
  if (level === "debug" && process.env.NODE_ENV === "production") return;
  const line = JSON.stringify({
    t: new Date().toISOString(),
    level,
    msg: redactText(msg),
    ...(fields ? (redactDeep(fields) as Record<string, unknown>) : {}),
  });
  if (level === "error") console.error(line);
  else if (level === "warn") console.warn(line);
  else console.log(line);
}

export const log = {
  debug: (msg: string, f?: Record<string, unknown>) => emit("debug", msg, f),
  info: (msg: string, f?: Record<string, unknown>) => emit("info", msg, f),
  warn: (msg: string, f?: Record<string, unknown>) => emit("warn", msg, f),
  error: (msg: string, f?: Record<string, unknown>) => emit("error", msg, f),
};
