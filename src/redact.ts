const MASK = "[REDACTED]";
const SENSITIVE_KEY_RE =
  /(?:pass(?:word)?|secret|token|api[_-]?key|private[_-]?key|client[_-]?secret|authorization|credential)/i;
/**
 * Replace an assignment value with MASK while preserving indentation, an
 * optional surrounding quote and a trailing "# comment" (the pi version
 * dropped comments after quoted values). An unterminated quote returns
 * `pendingQuote` so cloakText keeps masking continuation lines.
 */
function closingQuote(text: string, quote: string, start: number): number {
  for (let i = start; i < text.length; i++) {
    if (text[i] === "\\") i++;
    else if (text[i] === quote) return i;
  }
  return -1;
}

function maskAssignmentValue(value: string): { text: string; pendingQuote: string } {
  const leading = value.slice(0, value.length - value.trimStart().length);
  const trimmed = value.trimStart();
  if (!trimmed || trimmed.startsWith("#")) return { text: value, pendingQuote: "" };

  const quote = trimmed[0] === '"' || trimmed[0] === "'" ? trimmed[0] : "";
  if (quote) {
    const closing = closingQuote(trimmed, quote, 1);
    if (closing > 0) {
      return { text: `${leading}${quote}${MASK}${trimmed.slice(closing)}`, pendingQuote: "" };
    }
    return { text: `${leading}${quote}${MASK}`, pendingQuote: quote };
  }
  const comment = trimmed.match(/\s+#.*$/)?.[0] ?? "";
  return { text: `${leading}${MASK}${comment}`, pendingQuote: "" };
}

/** Mask likely secrets in tool output. `aggressive` also masks every env-style assignment. */
export function cloakText(rawText: string, aggressiveAssignments: boolean): string {
  let text = rawText;

  // Private key blocks are always sensitive, regardless of the tool/path.
  text = text.replace(
    /(-----BEGIN [^-\r\n]*PRIVATE KEY-----)[\s\S]*?(-----END [^-\r\n]*PRIVATE KEY-----)/g,
    `$1\n${MASK}\n$2`,
  );

  // High-confidence token formats commonly appear without a descriptive key.
  text = text
    .replace(/\b(AKIA|ASIA)[A-Z0-9]{16}\b/g, `$1${MASK}`)
    .replace(/\b((?:gh[pousr]|github_pat)_[A-Za-z0-9_]{8})[A-Za-z0-9_]+\b/g, `$1${MASK}`)
    .replace(/\b(glpat-[A-Za-z0-9_-]{8})[A-Za-z0-9_-]+\b/g, `$1${MASK}`)
    .replace(/\b(xox[baprs]-[A-Za-z0-9-]{8})[A-Za-z0-9-]+\b/g, `$1${MASK}`)
    .replace(/\b(AIza)[A-Za-z0-9_-]{35}\b/g, `$1${MASK}`)
    .replace(/\b(sk-(?:live-|test-|or-|ant-|proj-)?[A-Za-z0-9_-]{6})[A-Za-z0-9_-]{10,}\b/g, `$1${MASK}`)
    .replace(/\b((?:Bearer|Basic)\s+)[A-Za-z0-9._~+/=-]{12,}/gi, `$1${MASK}`)
    .replace(/\b(eyJ[A-Za-z0-9_-]{4,})\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\b/g, `$1.${MASK}.${MASK}`)
    // credentials embedded in connection URLs: scheme://user:password@host
    .replace(/(:\/\/[^\s/:@?#"']+):[^\s/@?#"']+(@)/g, `$1:${MASK}$2`);

  const lines = text.split(/(\r?\n)/);
  // continuation state for multi-line quoted assignment values
  let pendingQuote = "";
  for (let index = 0; index < lines.length; index += 2) {
    const line = lines[index] ?? "";

    if (pendingQuote !== "") {
      // still inside an unterminated quoted value: mask until the closing quote
      const end = closingQuote(line, pendingQuote, 0);
      if (end === -1) {
        lines[index] = line.trim() === "" ? line : MASK;
        continue;
      }
      lines[index] = `${MASK}${line.slice(end)}`;
      pendingQuote = "";
      continue;
    }

    let prefix = "";
    let content = line;

    // grep-style output such as `.env:API_KEY=value`
    const envPrefix = content.match(/^(.*(?:^|[/\\])\.env(?:\.[^:]+)?(?:[:\-]\d+)?[:\-])(.*)$/i);
    if (envPrefix) {
      prefix = envPrefix[1];
      content = envPrefix[2];
    } else {
      // omp hashline/grep anchors: "41:text", "*5:text", " 7|text"
      const anchor = content.match(/^(\s*\*?\d+(?:[:|]\s*|\t))(.*)$/);
      if (anchor) {
        prefix = anchor[1];
        content = anchor[2];
      }
    }

    let pending = "";
    // env-style assignment; declare/env dumps keep the "declare -x " prefix
    const assignment = content.match(
      /^(\s*(?:export\s+|declare\s+(?:--\s+)?-[a-zA-Z]+\s+)?[A-Za-z_][\w.-]*\s*=\s*)(.*)$/,
    );
    if (assignment && (aggressiveAssignments || Boolean(envPrefix) || SENSITIVE_KEY_RE.test(assignment[1]))) {
      const masked = maskAssignmentValue(assignment[2]);
      content = `${assignment[1]}${masked.text}`;
      pending = masked.pendingQuote;
    }

    if (pending === "") {
      // Anchored YAML/TOML-style fields with sensitive names: mask the full
      // rest of the line (the pi version only masked up to the first space).
      const field = content.match(/^(\s*["']?[A-Za-z_][\w.-]*["']?\s*[:=]\s*)(.*)$/);
      if (field && SENSITIVE_KEY_RE.test(field[1])) {
        const masked = maskAssignmentValue(field[2]);
        content = `${field[1]}${masked.text}`;
        pending = masked.pendingQuote;
      }
    }

    if (pending === "") {
      // Inline JSON-ish fields with clearly sensitive names (bounded mask).
      content = content.replace(
        /((?:["']?(?:pass(?:word)?|secret|token|api[_-]?key|private[_-]?key|client[_-]?secret|authorization|credential)["']?)\s*[:=][ \t]*)("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^,"'\s#};|&<>]+)/gi,
        (_match, key: string, value: string) => {
          const quote = value[0] === '"' || value[0] === "'" ? value[0] : "";
          return `${key}${quote}${MASK}${quote}`;
        },
      );
    }

    lines[index] = `${prefix}${content}`;
    pendingQuote = pending;
  }

  return lines.join("");
}

/** Reject ambiguous credential spans instead of classifying partially erased input. */
export function cloakInspectionText(raw: string, aggressive = false, shell = false): string | undefined {
  for (const match of raw.matchAll(/(["']?[A-Za-z_][\w.-]*["']?[ \t]*[:=])[ \t]*/g)) {
    if (!aggressive && !SENSITIVE_KEY_RE.test(match[1])) continue;
    const start = match.index! + match[0].length;
    const quote = raw[start];
    if (quote === '"' || quote === "'") {
      const end = closingQuote(raw, quote, start + 1);
      if (end < 0) return;
      const next = raw[end + 1];
      if (next !== undefined && !/\s/.test(next) && !',}]);|&<>'.includes(next)) return;
      if (shell && (quote === '"' ? /[$`]/.test(raw.slice(start + 1, end)) : raw.slice(start + 1, end).includes("\\"))) return;
    } else {
      const lineEnd = raw.indexOf("\n", start);
      const value = raw.slice(start, lineEnd < 0 ? undefined : lineEnd).replace(/[ \t]+#.*$/, "").trim();
      if (value && (/[\s;|&<>]/.test(value) || /^#/.test(value))) return;
    }
  }
  return cloakText(raw, aggressive);
}

export function isCredentialField(key: string): boolean {
  return SENSITIVE_KEY_RE.test(key);
}

export function maskCredentialValue(value: string): string {
  return value === "" ? value : MASK;
}

/** Redact sensitive leaves without changing the enclosing tool response schema. */
export function cloakValue(value: unknown, aggressive: boolean, sensitive = false): unknown {
  if (typeof value === "string") return sensitive ? maskCredentialValue(value) : cloakText(value, aggressive);
  if (typeof value === "number" || JSON.isRawJSON?.(value)) return sensitive ? 0 : value;
  if (typeof value === "boolean") return sensitive ? false : value;
  if (Array.isArray(value)) {
    let output: unknown[] | undefined;
    for (const [i, child] of value.entries()) {
      const safe = cloakValue(child, aggressive, sensitive);
      if (safe !== child) {
        output ??= value.slice();
        output[i] = safe;
      }
    }
    return output ?? value;
  }
  if (value === null || typeof value !== "object") return value;
  const fields = value as Record<string, unknown>;
  let output: Record<string, unknown> | undefined;
  for (const [key, child] of Object.entries(fields)) {
    const safe = cloakValue(child, aggressive, sensitive || SENSITIVE_KEY_RE.test(key));
    if (safe !== child) {
      output ??= { ...fields };
      Object.defineProperty(output, key, { value: safe, enumerable: true, configurable: true, writable: true });
    }
  }
  return output ?? value;
}
