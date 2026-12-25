import { expect, test } from "bun:test";
import { verify as verifySignature } from "node:crypto";
import { convexTest } from "convex-test";
import { actionGeneric, createFunctionHandle, makeFunctionReference } from "convex/server";
import { v } from "convex/values";
import { submitOrgPasskey } from "../src/component/npm/orgPasskey";
import * as passkeyReference from "../src/component/passkeyReference";
import schema from "../src/component/schema";
import {
  approveNpmSecurityKey,
  fromBase64Url,
  isNpmAccountName,
  isPasskeySignerHandle,
  NPM_RP_ID,
  npmPasskeySetup,
  npmPasskeySetupInstructions,
  npmTfaSetupUrl,
  rawEcdsaToDer,
  toBase64Url,
} from "../src/npmSecurityKey";

const toSpkiPem = (publicKeySpkiBase64: string): string =>
  `-----BEGIN PUBLIC KEY-----\n${publicKeySpkiBase64}\n-----END PUBLIC KEY-----\n`;

const challenge = toBase64Url(new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]));

const page = (rpId = "127.0.0.1", allowCredentials: ReadonlyArray<{ type: "public-key"; id: string }> = [{ type: "public-key", id: "cred-1" }]) =>
  `<!doctype html><script>window.__context__ = ${JSON.stringify({
    headerName: "x-spiferack",
    hash: "manifest-1",
    name: "auth/webauthn-login",
    context: {
      publicKeyCredentialRequestOptions: {
        challenge,
        rpId,
        timeout: 60000,
        userVerification: "preferred",
        allowCredentials,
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
      if (request.method === "GET") return new Response(page(), { headers: { "content-type": "text/html" } });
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
    expect(assertion.response.signature).toBe(toBase64Url(rawEcdsaToDer(new Uint8Array(64).fill(7))));
    expect(headers["cookie"]).toBeUndefined();
    const clientDataBytes = fromBase64Url(assertion.response.clientDataJSON);
    expect(clientDataBytes).toBeDefined();
    const clientData = JSON.parse(new TextDecoder().decode(clientDataBytes));
    expect(clientData).toMatchObject({ type: "webauthn.get", origin: server.url.origin, crossOrigin: false, challenge });
    expect(await approveNpmSecurityKey({
      pageUrl,
      sign: async () => ({ credentialId: "other-key", signature: new Uint8Array(64) }),
    })).toEqual({ status: "unavailable", reason: "npm asked for a different security key" });
    expect(posts).toBe(1);
    expect(await approveNpmSecurityKey({
      pageUrl,
      sign: async () => ({ credentialId: "cred-1", signature: new Uint8Array(63).fill(7) }),
    })).toEqual({ status: "unavailable", reason: "the organization's passkey could not answer npm" });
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

test("submitOrgPasskey signs directly through an internal Convex function handle with zero HTTP loopback and refuses when absent or failing", async () => {
  const keyPair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  const publicKeySpki = Buffer.from(await crypto.subtle.exportKey("spki", keyPair.publicKey)).toString("base64");
  const spkiPem = toSpkiPem(publicKeySpki);
  let passkeyInstalled = true;
  let sawSignArgs: { rpId: string; credentialId?: string; byteLength: number } | undefined;
  let pageGets = 0;
  let posts = 0;
  let verifiedSignature = false;

  const pageServer = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    async fetch(request) {
      if (request.method === "GET") {
        pageGets++;
        return new Response(page(NPM_RP_ID, [{ type: "public-key", id: "cred-1" }]), { headers: { "content-type": "text/html" } });
      }
      posts++;
      const parsed = (await request.json()) as {
        webAuthnAssertion?: {
          id?: string;
          response?: { authenticatorData?: string; clientDataJSON?: string; signature?: string };
        };
      };
      const response = parsed.webAuthnAssertion?.response;
      const authData = fromBase64Url(response?.authenticatorData ?? "");
      const clientData = fromBase64Url(response?.clientDataJSON ?? "");
      const derSig = fromBase64Url(response?.signature ?? "");
      if (authData === undefined || clientData === undefined || derSig === undefined) return new Response("bad", { status: 400 });
      expect(derSig[0]).toBe(0x30);
      const clientHash = new Uint8Array(await crypto.subtle.digest("SHA-256", new Uint8Array(clientData)));
      const signedBytes = new Uint8Array(authData.length + clientHash.length);
      signedBytes.set(authData, 0);
      signedBytes.set(clientHash, authData.length);
      verifiedSignature = verifySignature("sha256", signedBytes, { key: spkiPem, dsaEncoding: "der" }, derSig);
      return verifiedSignature ? Response.json({ ok: true }) : new Response("bad signature", { status: 401 });
    },
  });

  const keysModule = {
    signPasskeyInternal: actionGeneric({
      args: { rpId: v.string(), credentialId: v.optional(v.string()), signedBytes: v.bytes() },
      returns: v.object({ credentialId: v.string(), publicKeySpki: v.string(), signature: v.bytes() }),
      handler: async (_ctx, args) => {
        sawSignArgs = { rpId: args.rpId, credentialId: args.credentialId, byteLength: args.signedBytes.byteLength };
        if (!passkeyInstalled) throw new Error("No passkey credential matches that relying party for this organization.");
        if (args.rpId !== NPM_RP_ID) throw new Error("unexpected rpId");
        const signature = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, keyPair.privateKey, args.signedBytes);
        return { credentialId: "cred-1", publicKeySpki, signature };
      },
    }),
  };

  const harnessModule = {
    makeHandle: actionGeneric({
      args: {},
      handler: async () => await createFunctionHandle(makeFunctionReference<"action">("keys:signPasskeyInternal")),
    }),
    runSubmit: actionGeneric({
      args: {
        organization: v.string(),
        pageUrl: v.string(),
        signerHandle: v.optional(v.string()),
        credentialId: v.optional(v.string()),
      },
      handler: async (ctx, args) =>
        await submitOrgPasskey(ctx, args.organization, args.pageUrl, {
          ...(args.signerHandle === undefined ? {} : { signerHandle: args.signerHandle }),
          ...(args.credentialId === undefined ? {} : { credentialId: args.credentialId }),
        }),
    }),
  };

  const t = convexTest(schema, {
    "/convex/_generated/api.js": async () => ({}),
    "/convex/passkeyReference.ts": async () => passkeyReference,
    "/convex/keys.ts": async () => keysModule,
    "/convex/harness.ts": async () => harnessModule,
  });

  const prevRegistry = process.env.NPM_REGISTRY_URL;
  try {
    process.env.NPM_REGISTRY_URL = pageServer.url.origin;
    const pageUrl = `${pageServer.url.origin}/auth/cli/1`;

    // Refuses with zero network requests when no signer handle is configured.
    const noHandle = await t.action(makeFunctionReference<"action">("harness:runSubmit"), {
      organization: "org-1",
      pageUrl,
    });
    expect(noHandle).toEqual({ submitted: false, reason: "no passkey signer is configured for this organization" });
    expect(pageGets).toBe(0);
    expect(posts).toBe(0);

    // Refuses malformed non-handle strings before any network call.
    const badHandle = await t.action(makeFunctionReference<"action">("harness:runSubmit"), {
      organization: "org-1",
      pageUrl,
      signerHandle: "https://evil.example/org-passkey/npm",
    });
    expect(badHandle).toEqual({ submitted: false, reason: "invalid passkey signer handle" });
    expect(pageGets).toBe(0);

    // Wire the internal org-server signer handle and verify direct in-process ECDSA signing.
    const handle = await t.action(makeFunctionReference<"action">("harness:makeHandle"), {});
    expect(isPasskeySignerHandle(handle)).toBe(true);
    await t.mutation(makeFunctionReference<"mutation">("passkeyReference:configureSigner"), {
      organization: "org-1",
      signerHandle: handle,
    });

    const ok = await t.action(makeFunctionReference<"action">("harness:runSubmit"), {
      organization: "org-1",
      pageUrl,
    });
    expect(ok).toEqual({ submitted: true, credentialId: "cred-1" });
    expect(sawSignArgs).toEqual({ rpId: NPM_RP_ID, credentialId: undefined, byteLength: 69 });
    expect(posts).toBe(1);
    expect(verifiedSignature).toBe(true);

    // Successful sign automatically records passkeyId on passkeyReferences.
    const noted = await t.run(({ db }) =>
      db.query("passkeyReferences").withIndex("by_organization", (q) => q.eq("organization", "org-1")).unique(),
    );
    expect(noted).toMatchObject({ organization: "org-1", passkeyId: "cred-1", signerHandle: handle });

    // Refuses cleanly when the org server has no passkey registered for npm.
    passkeyInstalled = false;
    const missingPasskey = await t.action(makeFunctionReference<"action">("harness:runSubmit"), {
      organization: "org-1",
      pageUrl,
    });
    expect(missingPasskey).toMatchObject({ submitted: false });
    expect(posts).toBe(1);

    // Registry/page mismatch: loopback registry refuses live www.npmjs.com page; live registry refuses loopback page.
    passkeyInstalled = true;
    const livePageOnLoopback = await t.action(makeFunctionReference<"action">("harness:runSubmit"), {
      organization: "org-1",
      pageUrl: "https://www.npmjs.com/auth/cli/1",
    });
    expect(livePageOnLoopback).toEqual({
      submitted: false,
      reason: "npm's security-key page does not match the configured registry",
    });

    delete process.env.NPM_REGISTRY_URL;
    const loopbackPageOnLive = await t.action(makeFunctionReference<"action">("harness:runSubmit"), {
      organization: "org-1",
      pageUrl,
    });
    expect(loopbackPageOnLive).toEqual({
      submitted: false,
      reason: "npm's security-key page does not match the configured registry",
    });
    expect(posts).toBe(1);
  } finally {
    if (prevRegistry === undefined) delete process.env.NPM_REGISTRY_URL;
    else process.env.NPM_REGISTRY_URL = prevRegistry;
    pageServer.stop(true);
  }
});

test("derives and validates npm TFA setup deep links, onboarding instructions, and signer handles", () => {
  expect(isNpmAccountName("acme-bot")).toBe(true);
  expect(isNpmAccountName("Alex_1.2-test")).toBe(true);
  expect(isNpmAccountName("a")).toBe(true);
  expect(npmTfaSetupUrl("acme-bot")).toBe("https://www.npmjs.com/settings/acme-bot/tfa");
  expect(npmTfaSetupUrl("Alex_1.2-test")).toBe("https://www.npmjs.com/settings/Alex_1.2-test/tfa");
  expect(npmPasskeySetupInstructions("jive-sh")).toBe("Click Add Security Key and choose Jive (jive-sh)");
  expect(npmPasskeySetup({ account: "acme-bot", organization: "jive-sh" })).toEqual({
    rpId: NPM_RP_ID,
    account: "acme-bot",
    tfaSetupUrl: "https://www.npmjs.com/settings/acme-bot/tfa",
    instructions: "Click Add Security Key and choose Jive (jive-sh)",
  });

  for (const invalid of ["", ".", "..", ".hidden", "-dash", "_under", "@acme", "a/b", "a?x=1", "a#frag", "a%2fb", "a b", "../admin", "a".repeat(201)]) {
    expect(isNpmAccountName(invalid)).toBe(false);
    expect(npmTfaSetupUrl(invalid)).toBeNull();
    expect(npmPasskeySetup({ account: invalid, organization: "jive-sh" })).toBeNull();
  }
  for (const invalidOrg of ["", "   ", "org\nline", "a".repeat(201)]) {
    expect(npmPasskeySetup({ account: "acme-bot", organization: invalidOrg })).toBeNull();
  }

  expect(isPasskeySignerHandle("function://;keys.js:signPasskeyInternal")).toBe(true);
  expect(isPasskeySignerHandle("function://")).toBe(false);
  expect(isPasskeySignerHandle("https://example.com/org-passkey/npm")).toBe(false);
  expect(isPasskeySignerHandle("function://bad handle")).toBe(false);
  expect(isPasskeySignerHandle(`function://${"a".repeat(2040)}`)).toBe(false);
});

test("rawEcdsaToDer handles high-bit padding, leading-zero stripping, invalid lengths, and verifies with Node DER crypto", async () => {
  // Both r and s have high bit >= 0x80 -> each requires a 0x00 prefix (33 bytes each, 72 bytes total).
  const highBitRaw = new Uint8Array(64);
  highBitRaw[0] = 0x80;
  highBitRaw[31] = 0x01;
  highBitRaw[32] = 0xff;
  highBitRaw[63] = 0x02;
  const highBitDer = rawEcdsaToDer(highBitRaw);
  expect(highBitDer.byteLength).toBe(72);
  expect(highBitDer[0]).toBe(0x30);
  expect(highBitDer[1]).toBe(70);
  expect(highBitDer[2]).toBe(0x02);
  expect(highBitDer[3]).toBe(33);
  expect(highBitDer[4]).toBe(0x00);
  expect(highBitDer[5]).toBe(0x80);
  expect(highBitDer[37]).toBe(0x02);
  expect(highBitDer[38]).toBe(33);
  expect(highBitDer[39]).toBe(0x00);
  expect(highBitDer[40]).toBe(0xff);

  // Leading zeros stripped: r has leading zeros before < 0x80; s has multiple leading zeros before >= 0x80 (keeps one 0x00).
  const zeroLeadRaw = new Uint8Array(64);
  zeroLeadRaw[29] = 0x7f;
  zeroLeadRaw[30] = 0x10;
  zeroLeadRaw[31] = 0x20;
  zeroLeadRaw[62] = 0x80;
  zeroLeadRaw[63] = 0x05;
  expect([...rawEcdsaToDer(zeroLeadRaw)]).toEqual([
    0x30, 0x0a,
    0x02, 0x03, 0x7f, 0x10, 0x20,
    0x02, 0x03, 0x00, 0x80, 0x05,
  ]);

  // All-zero components encode canonically as single 0x00 bytes.
  expect([...rawEcdsaToDer(new Uint8Array(64))]).toEqual([
    0x30, 0x06,
    0x02, 0x01, 0x00,
    0x02, 0x01, 0x00,
  ]);

  // Rejects non-64-byte inputs (including pre-encoded DER lengths).
  for (const length of [0, 32, 63, 65, 70, 72]) {
    const bad = new Uint8Array(length);
    if (length > 0) bad[0] = 0x30;
    expect(() => rawEcdsaToDer(bad)).toThrow("Expected 64-byte raw P-256 ECDSA signature");
  }

  // Real WebCrypto P-256 signatures verify under Node's standard DER ECDSA verifier.
  const keyPair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  const spkiPem = toSpkiPem(Buffer.from(await crypto.subtle.exportKey("spki", keyPair.publicKey)).toString("base64"));
  let sawHighBit = false;
  let sawLowBit = false;
  for (let i = 0; i < 24; i++) {
    const payload = new TextEncoder().encode(`webauthn-payload-${i}`);
    const raw = new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, keyPair.privateKey, payload));
    if (raw[0]! >= 0x80 || raw[32]! >= 0x80) sawHighBit = true;
    if (raw[0]! < 0x80 || raw[32]! < 0x80) sawLowBit = true;
    const der = rawEcdsaToDer(raw);
    expect(der[0]).toBe(0x30);
    expect(verifySignature("sha256", payload, { key: spkiPem, dsaEncoding: "der" }, der)).toBe(true);
  }
  expect(sawHighBit).toBe(true);
  expect(sawLowBit).toBe(true);
});

test("forwards multiple Set-Cookie headers from GET to same-origin POST, handles fallback header parsing, and never forwards cross-origin", async () => {
  const seenCookies: Array<string | null> = [];
  const server = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    fetch(request) {
      if (request.method === "GET") {
        const headers = new Headers({ "content-type": "text/html" });
        headers.append("set-cookie", "_cs=csrf-cookie-1; Path=/; HttpOnly; Secure; SameSite=Lax");
        headers.append("set-cookie", "spiferack=sess-2; Path=/; Expires=Wed, 21 Oct 2026 07:28:00 GMT");
        headers.append("set-cookie", "token=abc==; Path=/");
        return new Response(page(), { headers });
      }
      seenCookies.push(request.headers.get("cookie"));
      return Response.json({ ok: true });
    },
  });
  const sign = async () => ({ credentialId: "cred-1", signature: new Uint8Array(64).fill(9) });
  try {
    expect(await approveNpmSecurityKey({ pageUrl: `${server.url.origin}/auth/cli/1`, sign })).toEqual({ status: "submitted" });
    expect(seenCookies).toEqual(["_cs=csrf-cookie-1; spiferack=sess-2; token=abc=="]);
  } finally {
    server.stop(true);
  }

  // Fallback path when a mock Response.headers lacks getSetCookie().
  let fallbackCookieHeader: string | undefined;
  let fallbackPosts = 0;
  const mockFetch = (async (_input: RequestInfo | URL, init?: RequestInit) => {
    if (init?.method !== "POST") {
      return {
        ok: true,
        status: 200,
        headers: {
          has: () => false,
          get: (name: string) =>
            name.toLowerCase() === "set-cookie"
              ? "_cs=csrf-fallback; Path=/; Expires=Wed, 21 Oct 2026 07:28:00 GMT, sid=sess-fallback; HttpOnly"
              : null,
        },
        text: async () => page(NPM_RP_ID),
      } as unknown as Response;
    }
    fallbackPosts++;
    fallbackCookieHeader = (init.headers as Record<string, string>).cookie;
    return new Response(JSON.stringify({ ok: true }), { status: 200 });
  }) as unknown as typeof fetch;

  expect(await approveNpmSecurityKey({ pageUrl: "https://www.npmjs.com/auth/cli/1", sign, fetch: mockFetch })).toEqual({ status: "submitted" });
  expect(fallbackPosts).toBe(1);
  expect(fallbackCookieHeader).toBe("_cs=csrf-fallback; sid=sess-fallback");

  // Cross-origin action is refused and never receives forwarded cookies.
  let crossOriginPosts = 0;
  const crossOriginHtml = page(NPM_RP_ID).replace("/login/security-key", "https://evil.example/login/security-key");
  const crossOriginFetch = (async (_input: RequestInfo | URL, init?: RequestInit) => {
    if (init?.method === "POST") {
      crossOriginPosts++;
      return Response.json({ ok: true });
    }
    const headers = new Headers({ "content-type": "text/html" });
    headers.append("set-cookie", "_cs=secret-cookie; Path=/; HttpOnly");
    return new Response(crossOriginHtml, { headers });
  }) as unknown as typeof fetch;

  expect(await approveNpmSecurityKey({ pageUrl: "https://www.npmjs.com/auth/cli/1", sign, fetch: crossOriginFetch })).toEqual({
    status: "unavailable",
    reason: "npm's security-key form posts somewhere other than its page",
  });
  expect(crossOriginPosts).toBe(0);
});
