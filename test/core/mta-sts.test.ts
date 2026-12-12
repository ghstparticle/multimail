/**
 * Real-`workerd` tests for RFC 8461 `GET /.well-known/mta-sts.txt` and strict
 * `mta-sts.*` hostname isolation on `mmv2-core`.
 */

import { env } from "cloudflare:workers";
import { describe, expect, it } from "vitest";
import { createCoreHandler } from "../../src/core/worker.ts";

describe("mmv2-core MTA-STS policy endpoint & strict hostname isolation (workerd)", () => {
  const mtaStsUrl = "https://mta-sts.agents.multimail.dev/.well-known/mta-sts.txt";

  it("serves exact RFC 8461 CRLF policy in testing mode by default with strict headers", async () => {
    const app = createCoreHandler();
    const resp = await app.fetch(new Request(mtaStsUrl, { method: "GET" }), env);

    expect(resp.status).toBe(200);
    expect(resp.headers.get("content-type")).toBe("text/plain; charset=utf-8");
    expect(resp.headers.get("cache-control")).toBe("public, max-age=3600");
    expect(resp.headers.get("x-content-type-options")).toBe("nosniff");

    const body = await resp.text();
    expect(body).toBe(
      "version: STSv1\r\n" +
        "mode: testing\r\n" +
        "mx: *.mx.cloudflare.net\r\n" +
        "max_age: 86400\r\n",
    );
  });

  it("serves enforce mode and clamps positive max_age to RFC 8461 range 86400..=31557600", async () => {
    const app = createCoreHandler();

    const enforceResp = await app.fetch(new Request(mtaStsUrl, { method: "GET" }), {
      ...env,
      MTA_STS_MODE: "enforce",
      MTA_STS_MAX_AGE: "604800",
    });
    expect(enforceResp.status).toBe(200);
    expect(await enforceResp.text()).toBe(
      "version: STSv1\r\n" +
        "mode: enforce\r\n" +
        "mx: *.mx.cloudflare.net\r\n" +
        "max_age: 604800\r\n",
    );

    const lowClamped = await app.fetch(new Request(mtaStsUrl, { method: "GET" }), {
      ...env,
      MTA_STS_MODE: "testing",
      MTA_STS_MAX_AGE: "60",
    });
    expect(lowClamped.status).toBe(200);
    expect(await lowClamped.text()).toBe(
      "version: STSv1\r\n" +
        "mode: testing\r\n" +
        "mx: *.mx.cloudflare.net\r\n" +
        "max_age: 86400\r\n",
    );

    const highClamped = await app.fetch(new Request(mtaStsUrl, { method: "GET" }), {
      ...env,
      MTA_STS_MODE: "enforce",
      MTA_STS_MAX_AGE: "99999999",
    });
    expect(highClamped.status).toBe(200);
    expect(await highClamped.text()).toBe(
      "version: STSv1\r\n" +
        "mode: enforce\r\n" +
        "mx: *.mx.cloudflare.net\r\n" +
        "max_age: 31557600\r\n",
    );
  });

  it("fails closed (500) on invalid MTA_STS_MODE or MTA_STS_MAX_AGE without reflecting raw env strings", async () => {
    const app = createCoreHandler();

    const badModes = [
      "none",
      "TESTING",
      "enforce\r\nmx: evil.example",
      "strict",
      "testing; injected=1",
    ];
    for (const badMode of badModes) {
      const resp = await app.fetch(new Request(mtaStsUrl, { method: "GET" }), {
        ...env,
        MTA_STS_MODE: badMode,
      });
      expect(resp.status).toBe(500);
      expect(resp.headers.get("x-content-type-options")).toBe("nosniff");
      const text = await resp.text();
      expect(text).not.toContain("evil.example");
      expect(text).not.toContain("injected=1");
      expect(text).not.toContain("STSv1");
    }

    const badMaxAges = ["0", "-86400", "86400.5", "abc", "86400\r\nmode: none"];
    for (const badMaxAge of badMaxAges) {
      const resp = await app.fetch(new Request(mtaStsUrl, { method: "GET" }), {
        ...env,
        MTA_STS_MODE: "testing",
        MTA_STS_MAX_AGE: badMaxAge,
      });
      expect(resp.status).toBe(500);
      const text = await resp.text();
      expect(text).not.toContain("mode: none");
      expect(text).not.toContain("STSv1");
    }
  });

  it("returns 405 Method Not Allowed on non-GET requests to /.well-known/mta-sts.txt", async () => {
    const app = createCoreHandler();
    for (const method of ["POST", "PUT", "DELETE", "PATCH", "HEAD"]) {
      const resp = await app.fetch(new Request(mtaStsUrl, { method }), env);
      expect(resp.status).toBe(405);
      expect(resp.headers.get("allow")).toBe("GET");
      expect(resp.headers.get("x-content-type-options")).toBe("nosniff");
    }
  });

  it("enforces strict hostname isolation: returns 404 for /v2/mailboxes/... and /v2/approvals/... on mta-sts.*", async () => {
    const app = createCoreHandler();

    const blockedRequests = [
      new Request("https://mta-sts.agents.multimail.dev/v2/mailboxes/nate@agents.multimail.dev/messages", {
        method: "GET",
      }),
      new Request("https://mta-sts.agents.multimail.dev/v2/mailboxes/nate@agents.multimail.dev/messages", {
        method: "POST",
        body: "{}",
      }),
      new Request(
        "https://mta-sts.agents.multimail.dev/v2/mailboxes/nate@agents.multimail.dev/messages/01JFMV2MSG0000000000000001",
        { method: "GET" },
      ),
      new Request("https://mta-sts.agents.multimail.dev/v2/approvals/01JFMV2APPR000000000000001", {
        method: "GET",
      }),
      new Request(
        "https://mta-sts.agents.multimail.dev/v2/approvals/01JFMV2APPR000000000000001/confirm",
        { method: "POST" },
      ),
      new Request(
        "https://mta-sts.agents.multimail.dev/v2/approvals/01JFMV2APPR000000000000001/reject",
        { method: "POST" },
      ),
      new Request("https://MTA-STS.agents.multimail.dev/v2/mailboxes/nate@agents.multimail.dev/messages", {
        method: "GET",
      }),
      new Request("https://mta-sts.agents.multimail.dev/", { method: "GET" }),
      new Request("https://mta-sts.agents.multimail.dev/.well-known/mta-sts.txt/extra", {
        method: "GET",
      }),
    ];

    for (const req of blockedRequests) {
      const resp = await app.fetch(req, env);
      expect(resp.status).toBe(404);
      expect(resp.headers.get("x-content-type-options")).toBe("nosniff");
    }

    // Conversely, /.well-known/mta-sts.txt is not served on the API hostname.
    const apiStsResp = await app.fetch(
      new Request("https://api.agents.multimail.dev/.well-known/mta-sts.txt", { method: "GET" }),
      env,
    );
    expect(apiStsResp.status).toBe(404);
  });
});
