/**
 * Client-side secret redaction for .cursor/mcp.json and claude_desktop_config.json.
 * Runs entirely in the browser BEFORE any payload leaves the user's machine.
 */

export interface RedactionResult {
  redactedConfig: Record<string, unknown>;
  redactedCount: number;
}

export function redactMcpConfigClientSide(
  rawConfig: Record<string, unknown>
): RedactionResult {
  const cloned = JSON.parse(JSON.stringify(rawConfig)) as Record<string, unknown>;
  let redactedCount = 0;

  const servers = cloned.mcpServers;
  if (servers && typeof servers === "object" && !Array.isArray(servers)) {
    for (const serverCfg of Object.values(servers as Record<string, unknown>)) {
      if (
        serverCfg &&
        typeof serverCfg === "object" &&
        !Array.isArray(serverCfg)
      ) {
        const cfgObj = serverCfg as Record<string, unknown>;
        if (
          cfgObj.env &&
          typeof cfgObj.env === "object" &&
          !Array.isArray(cfgObj.env)
        ) {
          const envObj = cfgObj.env as Record<string, unknown>;
          for (const key of Object.keys(envObj)) {
            if (envObj[key] !== "<REDACTED_SECRET>") {
              envObj[key] = "<REDACTED_SECRET>";
              redactedCount += 1;
            }
          }
        }
      }
    }
  }

  return { redactedConfig: cloned, redactedCount };
}
