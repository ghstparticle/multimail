import type {} from "@cloudflare/vitest-plugin/types";
import type { D1Migration } from "@cloudflare/vitest-plugin";
import type { AgentDO } from "../../src/do/agent.ts";

declare global {
  namespace Cloudflare {
    interface Env {
      readonly AGENT_DO: DurableObjectNamespace<AgentDO>;
      readonly CONFIG_DB: D1Database;
      readonly TEST_MIGRATIONS: readonly D1Migration[];
      readonly MTA_STS_MODE?: string | undefined;
      readonly MTA_STS_MAX_AGE?: string | undefined;
    }
  }
}
