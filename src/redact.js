const SECRET_PATTERNS = [
  { label: "bearer credential", expression: /\bBearer\s+[A-Za-z0-9._~+\/-]{8,}/gi },
  {
    label: "basic credential",
    expression: /(\bauthori[sz]ation["']?\s*[=:]\s*["']?basic\s+)[A-Za-z0-9+\/]+=*/gi,
    replacement: (_match, prefix) => `${prefix}[redacted basic credential]`
  },
  {
    label: "named credential",
    expression:
      /\b[\w-]{0,64}?(api[_-]?key|token|secret|password)["']?\s*[=:]\s*(?:"(?:\\.|[^"\\\r\n])*"|'(?:\\.|[^'\\\r\n])*'|[^\s,;]+)/gi
  },
  {
    label: "environment assignment",
    expression:
      /(^|[\s"'(,;])([A-Za-z_][A-Za-z0-9_]{0,63})\s*=\s*(?:"(?:\\.|[^"\\\r\n])*"|'(?:\\.|[^'\\\r\n])*'|[^\s]+)/gm,
    replacement: (_match, prefix, key) =>
      `${prefix}${key}=[redacted environment value]`
  },
  {
    label: "URL credential",
    expression: /\b([a-z][a-z0-9+.-]{0,31}:\/\/)[^\s:@\/]*:[^\s@\/]+@/gi,
    replacement: (_match, scheme) => `${scheme}[redacted URL credential]@`
  },
  { label: "Unix path", expression: /(?<![\w./])(?:file:\/\/)?\/(?:Users|home|root|private|var|opt|srv|tmp)\/[^\s"')\]]+/g },
  { label: "Windows path", expression: /\b[A-Za-z]:\\(?:[^\s"']+\\)*[^\s"']*/g }
];

export function sanitiseText(input) {
  let value = String(input);
  const redactions = [];
  for (const pattern of SECRET_PATTERNS) {
    value = value.replace(pattern.expression, (match, ...captures) => {
      redactions.push(pattern.label);
      if (pattern.replacement) {
        return pattern.replacement(match, ...captures);
      }
      const prefix = match.startsWith("/") || /^[A-Za-z]:\\/.test(match) ? "" : match[0].match(/[\s"'(]/)?.[0] ?? "";
      return `${prefix}[redacted ${pattern.label}]`;
    });
  }
  return { value, redactions };
}

function protectedFieldCategory(key) {
  const normalised = String(key).toLowerCase().replaceAll(/[^a-z0-9]/g, "");
  if (
    ["env", "environment", "environmentvariables", "processenv"].includes(
      normalised
    )
  ) {
    return "environment values";
  }
  if (["host", "hostname"].includes(normalised)) return "host name";
  if (normalised === "networkinterfaces") return "network interfaces";
  if (
    /(api.?key|authori[sz]ation|cookie|credential|passw(or)?d|secret|token)/i.test(
      String(key)
    )
  ) {
    return "sensitive field";
  }
  return undefined;
}

export function sanitiseValue(value, notices) {
  if (typeof value === "string") {
    const result = sanitiseText(value);
    notices.push(...result.redactions);
    return result.value;
  }
  if (Array.isArray(value)) return value.slice(0, 1_000).map((item) => sanitiseValue(item, notices));
  if (value && typeof value === "object") {
    return Object.fromEntries(
      Object.entries(value).slice(0, 1_000).map(([key, item]) => {
        const safeKey = sanitiseText(key);
        notices.push(...safeKey.redactions);
        const protectedCategory = protectedFieldCategory(key);
        if (protectedCategory) {
          notices.push(protectedCategory);
          return [safeKey.value, `[redacted ${protectedCategory}]`];
        }
        return [safeKey.value, sanitiseValue(item, notices)];
      })
    );
  }
  return value;
}
