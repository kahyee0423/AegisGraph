export interface RedactionResult {
  redactedConfig: Record<string, unknown>;
  redactedCount: number;
}

const REDACTED = "<REDACTED_SECRET>";

const CONN_STRING_RE =
  /\b((?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?|https?):\/\/)([^:@/\s]+):([^@/\s]+)@/gi;

const TOKEN_PREFIX_RE =
  /\b(?:sk-(?:proj-|ant-)?[A-Za-z0-9_-]{12,}|sk_(?:live|test)_[A-Za-z0-9]{12,}|gh[pousr]_[A-Za-z0-9_]{16,}|xox[baprs]-[A-Za-z0-9-]{10,}|ATATT3x[A-Za-z0-9_-]{12,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{20,})\b/g;

const BEARER_RE = /\b(Bearer\s+)[A-Za-z0-9._-]{12,}/gi;

const INLINE_FLAG_SECRET_RE =
  /^(--?(?:api[-_]?key|token|secret|password|passwd|auth[-_]?token|access[-_]?key|private[-_]?key|dsn|connection[-_]?string)=)(.+)$/i;

const SPLIT_FLAG_SECRET_RE =
  /^--?(?:api[-_]?key|token|secret|password|passwd|auth[-_]?token|access[-_]?key|private[-_]?key|dsn|connection[-_]?string)$/i;

export function scrubArgString(value: string): {
  scrubbed: string;
  count: number;
} {
  if (value === REDACTED) return { scrubbed: value, count: 0 };

  let count = 0;
  let result = value;

  const inlineMatch = result.match(INLINE_FLAG_SECRET_RE);
  if (inlineMatch && inlineMatch[2] !== REDACTED) {
    return { scrubbed: `${inlineMatch[1]}${REDACTED}`, count: 1 };
  }

  result = result.replace(CONN_STRING_RE, (_m, proto: string, user: string, pass: string) => {
    if (pass === REDACTED) return `${proto}${user}:${pass}@`;
    count += 1;
    return `${proto}${user}:${REDACTED}@`;
  });

  result = result.replace(TOKEN_PREFIX_RE, () => {
    count += 1;
    return REDACTED;
  });

  result = result.replace(BEARER_RE, (_m, prefix: string) => {
    count += 1;
    return `${prefix}${REDACTED}`;
  });

  return { scrubbed: result, count };
}

export function redactMcpConfigClientSide(
  rawConfig: Record<string, unknown>
): RedactionResult {
  const cloned = JSON.parse(JSON.stringify(rawConfig)) as Record<string, unknown>;
  let redactedCount = 0;

  const servers = cloned.mcpServers ?? cloned.servers;
  if (servers && typeof servers === "object" && !Array.isArray(servers)) {
    for (const serverCfg of Object.values(servers as Record<string, unknown>)) {
      if (
        !serverCfg ||
        typeof serverCfg !== "object" ||
        Array.isArray(serverCfg)
      ) {
        continue;
      }

      const cfgObj = serverCfg as Record<string, unknown>;

      if (
        cfgObj.env &&
        typeof cfgObj.env === "object" &&
        !Array.isArray(cfgObj.env)
      ) {
        const envObj = cfgObj.env as Record<string, unknown>;
        for (const key of Object.keys(envObj)) {
          if (envObj[key] !== REDACTED) {
            envObj[key] = REDACTED;
            redactedCount += 1;
          }
        }
      }

      if (Array.isArray(cfgObj.args)) {
        const args = cfgObj.args;
        for (let i = 0; i < args.length; i += 1) {
          const item = args[i];
          if (typeof item !== "string") continue;

          if (
            SPLIT_FLAG_SECRET_RE.test(item) &&
            i + 1 < args.length &&
            typeof args[i + 1] === "string"
          ) {
            if (args[i + 1] !== REDACTED) {
              args[i + 1] = REDACTED;
              redactedCount += 1;
            }
            i += 1;
            continue;
          }

          const { scrubbed, count } = scrubArgString(item);
          if (count > 0) {
            args[i] = scrubbed;
            redactedCount += count;
          }
        }
      }
    }
  }

  return { redactedConfig: cloned, redactedCount };
}
