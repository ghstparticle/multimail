import { cloudflareTest, readD1Migrations } from "@cloudflare/vitest-plugin";
import { defineConfig } from "vitest/config";

export default defineConfig(async () => {
  const migrations = await readD1Migrations("./migrations/d1");
  return {
    test: {
      include: ["test/core/**/*.test.ts"],
    },
    plugins: [
      cloudflareTest({
        wrangler: { configPath: "./wrangler.core.toml" },
        miniflare: {
          bindings: {
            TEST_MIGRATIONS: migrations,
          },
          workers: [
            {
              name: "mmv2-ingress",
              modules: true,
              compatibilityDate: "2026-12-01",
              durableObjects: {
                MAILBOX_DO: "MailboxDO",
              },
              script: `
                import { DurableObject } from "cloudflare:workers";

                const MISMATCHED_ENVELOPE = {
                  schema: "multimail.v2.untrusted-email/1",
                  id: "01JFMV2BADMB00000000000001",
                  mailbox: "syzy@agents.multimail.dev",
                  received_at: "2026-12-08T16:00:00Z",
                  provenance: "untrusted_external",
                  trust_tier: "unverified_external",
                  taint_flags: [],
                  auth: { cf: "unavailable", proof: "absent" },
                  headers: {
                    from: "sender@example.com",
                    to: ["syzy@agents.multimail.dev"],
                    cc: [],
                    subject: "Wrong mailbox",
                    date_raw: "Tue, 08 Dec 2026 16:00:00 +0000",
                    message_id: "<bad@example.com>",
                    references: [],
                  },
                  text_body: "should be rejected",
                  html_sanitized: null,
                  attachments: [],
                  raw: {
                    r2_key: "raw/syzy@agents.multimail.dev/01JFMV2BADMB00000000000001.eml",
                    sha256: "a".repeat(64),
                    size: 128,
                  },
                };

                const MISMATCHED_ROW = {
                  id: MISMATCHED_ENVELOPE.id,
                  received_at: 1796740800,
                  tier: "unverified_external",
                  raw_sha256_hex: "a".repeat(64),
                  raw_key: MISMATCHED_ENVELOPE.raw.r2_key,
                  envelope_json: JSON.stringify(MISMATCHED_ENVELOPE),
                  state: "unread",
                  notified_at: 1796740800,
                };

                export class MailboxDO extends DurableObject {
                  listMessagesPage(options) {
                    if (options && options.cursor === "cross_mailbox_bug") {
                      return { items: [MISMATCHED_ROW], nextCursor: null };
                    }
                    return { items: [], nextCursor: null };
                  }

                  getMessage(id) {
                    if (id === MISMATCHED_ROW.id) {
                      return MISMATCHED_ROW;
                    }
                    return null;
                  }
                }

                export default {
                  fetch() {
                    return new Response("mmv2-ingress-stub", { status: 200 });
                  },
                };
              `,
            },
          ],
        },
      }),
    ],
  };
});
