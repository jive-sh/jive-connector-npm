import { expect, test } from "bun:test";
import { open } from "jive-abstract-connector";
import { submitOrgPasskey } from "../src/component/npm/orgPasskey";
import { approveNpmSecurityKey, fromBase64Url, toBase64Url } from "../src/npmSecurityKey";

const challenge = toBase64Url(new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]));

const page = (origin: string) => `<!doctype html><script>window.__context__ = ${JSON.stringify({
  headerName: "x-spiferack",
  hash: "manifest-1",
  name: "auth/webauthn-login",
  context: {
    publicKeyCredentialRequestOptions: {
      challenge,
      rpId: "127.0.0.1",
      timeout: 60000,
      userVerification: "preferred",
      allowCredentials: [{ type: "public-key", id: "cred-1" }],
    },
    csrftoken: "csrf-1",
    action: "/login/security-key",
    errorCount: 4,
    isTfaEscalation: false,
    isNewPublishAuthEscalation: true,
    isNewPasswordResetFlowEscalation: false,
    originalUrl: "/settings",
  },
})}</script>`;

test("posts npm's webauthn form and does not post when the page is a challenge or asks for another key", async () => {
  let posts = 0;
  let body: Record<string, unknown> | undefined;
  const headers: Record<string, string> = {};
  const server = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    fetch(request) {
      const url = new URL(request.url);
      if (request.method === "GET" && url.pathname === "/challenge") {
        return new Response("Just a moment...", { status: 403, headers: { "cf-mitigated": "challenge" } });
      }
      if (request.method === "GET") return new Response(page(server.url.origin), { headers: { "content-type": "text/html" } });
      posts++;
      request.headers.forEach((value, key) => { headers[key] = value; });
      return request.json().then((parsed) => {
        body = parsed as Record<string, unknown>;
        return Response.json({ ok: true });
      });
    },
  });
  const sign = async (signedBytes: Uint8Array) => {
    expect(signedBytes.byteLength).toBe(69);
    return { credentialId: "cred-1", signature: new Uint8Array(64).fill(7) };
  };
  try {
    const pageUrl = `${server.url.origin}/auth/cli/1`;
    expect(await approveNpmSecurityKey({ pageUrl, sign })).toEqual({ status: "submitted" });
    expect(posts).toBe(1);
    expect(headers["content-type"]).toBe("application/json");
    expect(headers["x-requested-with"]).toBe("XMLHttpRequest");
    expect(headers["manifest-hash"]).toBe("manifest-1");
    expect(headers["x-spiferack"]).toBe("1");
    expect(body).toMatchObject({
      formName: "webauthn",
      isTfaEscalation: false,
      isNewPublishAuthEscalation: true,
      isNewPasswordResetFlowEscalation: false,
      didOptForCooldown: false,
      originalUrl: "/settings",
      csrftoken: "csrf-1",
      errorCount: 0,
    });
    const assertion = body?.webAuthnAssertion as { id: string; rawId: string; response: { signature: string; userHandle: null; clientDataJSON: string } };
    expect(assertion.id).toBe("cred-1");
    expect(assertion.rawId).toBe("cred-1");
    expect(assertion.response.userHandle).toBeNull();
    expect(assertion.response.signature).toBe(toBase64Url(new Uint8Array(64).fill(7)));
    const clientDataBytes = fromBase64Url(assertion.response.clientDataJSON);
    expect(clientDataBytes).toBeDefined();
    const clientData = JSON.parse(new TextDecoder().decode(clientDataBytes));
    expect(clientData).toMatchObject({ type: "webauthn.get", origin: server.url.origin, crossOrigin: false, challenge });
    expect(await approveNpmSecurityKey({
      pageUrl,
      sign: async () => ({ credentialId: "other-key", signature: new Uint8Array(64) }),
    })).toEqual({ status: "unavailable", reason: "npm asked for a different security key" });
    expect(posts).toBe(1);
    expect(await approveNpmSecurityKey({ pageUrl: `${server.url.origin}/challenge`, sign })).toEqual({
      status: "unavailable", reason: "npm's security-key page is behind a challenge",
    });
    expect(posts).toBe(1);
    expect(await approveNpmSecurityKey({ pageUrl: "https://example.com/login", sign })).toEqual({
      status: "unavailable", reason: "npm's security-key page is not on www.npmjs.com",
    });
  } finally {
    server.stop(true);
  }
});

test("a live registry asks this deployment to sign, then posts npm's form", async () => {
  const key = `1:${Buffer.alloc(32, 3).toString("base64")}`;
  let posts = 0;
  let sawCredential = "";
  const pageServer = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    fetch(request) {
      if (request.method === "GET") return new Response(page(new URL(request.url).origin), { headers: { "content-type": "text/html" } });
      posts++;
      return request.json().then((parsed) => {
        sawCredential = (parsed as { webAuthnAssertion?: { id?: string } }).webAuthnAssertion?.id ?? "";
        return Response.json({ ok: true });
      });
    },
  });
  const signer = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    async fetch(request) {
      const body = await request.json() as { organizationId?: string; keyVersion?: number; sealed?: string };
      const opened = await open(key, { keyVersion: body.keyVersion ?? 0, sealed: body.sealed ?? "" }, `npm-org-passkey:${body.organizationId ?? ""}`);
      if (typeof opened === "string") return new Response(null, { status: 403 });
      const payload = JSON.parse(opened.plaintext) as { organizationId: string; rpId: string; challenge: string; exp: number };
      if (payload.organizationId !== "org-1" || payload.rpId !== "www.npmjs.com") return new Response(null, { status: 403 });
      if (payload.exp < Date.now() || payload.exp > Date.now() + 5 * 60_000) return new Response(null, { status: 403 });
      const challenge = fromBase64Url(payload.challenge);
      if (challenge === undefined || challenge.byteLength < 32) return new Response(null, { status: 403 });
      return Response.json({ credentialId: "cred-1", signature: toBase64Url(new Uint8Array(64).fill(9)) });
    },
  });
  const previous = {
    CONNECTION_KEY: process.env.CONNECTION_KEY,
    CONVEX_SITE_URL: process.env.CONVEX_SITE_URL,
    NPM_REGISTRY_URL: process.env.NPM_REGISTRY_URL,
  };
  const restore = () => {
    for (const name of ["CONNECTION_KEY", "CONVEX_SITE_URL", "NPM_REGISTRY_URL"] as const) {
      const value = previous[name];
      if (value === undefined) delete process.env[name];
      else process.env[name] = value;
    }
  };
  try {
    process.env.CONNECTION_KEY = key;
    process.env.CONVEX_SITE_URL = signer.url.origin;
    process.env.NPM_REGISTRY_URL = "https://registry.npmjs.org";
    expect(await submitOrgPasskey("org-1", `${pageServer.url.origin}/auth/cli/1`)).toBe(true);
    expect(posts).toBe(1);
    expect(sawCredential).toBe("cred-1");
    process.env.NPM_REGISTRY_URL = pageServer.url.origin;
    expect(await submitOrgPasskey("org-1", `${pageServer.url.origin}/auth/cli/1`)).toBe(false);
    expect(posts).toBe(1);
    delete process.env.NPM_REGISTRY_URL;
    expect(await submitOrgPasskey("org-1", `${pageServer.url.origin}/auth/cli/1`)).toBe(true);
    expect(posts).toBe(2);
    process.env.CONNECTION_KEY = `1:${Buffer.alloc(32, 4).toString("base64")}`;
    expect(await submitOrgPasskey("org-1", `${pageServer.url.origin}/auth/cli/1`)).toBe(false);
    expect(posts).toBe(2);
  } finally {
    restore();
    pageServer.stop(true);
    signer.stop(true);
  }
});
