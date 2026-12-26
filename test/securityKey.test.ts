import { describe, expect, test } from "bun:test";
import { convexTest } from "convex-test";
import { actionGeneric, makeFunctionReference } from "convex/server";
import { v } from "convex/values";
import { Option } from "effect";
import * as connection from "../src/component/connection";
import { submitOrgPasskey } from "../src/component/npm/orgPasskey";
import * as passkeyReference from "../src/component/passkeyReference";
import schema from "../src/component/schema";
import {
  approveNpmSecurityKey,
  bytesOfBase64Url,
  isNpmAccountName,
  NPM_RP_ID,
  npmPasskeySetupInstructions,
  npmPasskeySetupOf,
  npmTfaSettingsUrl,
  rawEcdsaToDer,
  toBase64Url,
} from "../src/npmSecurityKey";
import { withEnvironment } from "./environment";
import { bodyOf, headerOf, json } from "./json";
import { asking, bytesOf, CHALLENGE, Form, html, makePasskey, npmSite, pageWith } from "./passkey";

const page = (rpId = "127.0.0.1", keys: ReadonlyArray<string> = ["cred-1"]) =>
  pageWith({
    ...asking(rpId, keys),
    errorCount: 4,
    isTfaEscalation: false,
    isNewPublishAuthEscalation: true,
    isNewPasswordResetFlowEscalation: false,
    originalUrl: "/settings",
  });

test("posts npm's webauthn form and does not post when the page is a challenge or asks for another key", async () => {
  const posted: Array<{ readonly headers: Headers; readonly body: string }> = [];
  const server = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    fetch: async (request) => {
      if (request.method === "GET" && new URL(request.url).pathname === "/challenge") {
        return new Response("Just a moment...", { status: 403, headers: { "cf-mitigated": "challenge" } });
      }
      if (request.method === "GET") return html(page());
      posted.push({ headers: request.headers, body: await request.text() });
      return json({ ok: true });
    },
  });
  const signed = new Uint8Array(64).fill(7);
  const sign = async (signedBytes: Uint8Array) => {
    expect(signedBytes.byteLength).toBe(69);
    return { credentialId: "cred-1", signature: signed };
  };
  const pageUrl = `${server.url.origin}/auth/cli/1`;
  try {
    expect(await approveNpmSecurityKey({ pageUrl, sign, fetch })).toEqual({ status: "submitted" });
    expect(posted).toHaveLength(1);
    for (const { headers, body } of posted) {
      for (const [name, value] of [
        ["content-type", "application/json"],
        ["x-requested-with", "XMLHttpRequest"],
        ["manifest-hash", "manifest-1"],
        ["x-spiferack", "1"],
      ] as const) {
        expect(Option.fromNullOr(headers.get(name))).toEqual(Option.some(value));
      }
      expect(headers.has("cookie")).toBe(false);
      expect(JSON.parse(body)).toMatchObject({
        formName: "webauthn",
        isTfaEscalation: false,
        isNewPublishAuthEscalation: true,
        isNewPasswordResetFlowEscalation: false,
        didOptForCooldown: false,
        originalUrl: "/settings",
        csrftoken: "csrf-1",
        errorCount: 0,
      });
      const { id, rawId, response } = bodyOf(Form, body).webAuthnAssertion;
      expect([id, rawId]).toEqual(["cred-1", "cred-1"]);
      expect(response.userHandle).toEqual(Option.none());
      expect(response.signature).toBe(toBase64Url(rawEcdsaToDer(signed)));
      expect(JSON.parse(new TextDecoder().decode(bytesOf(response.clientDataJSON)))).toMatchObject({
        type: "webauthn.get",
        origin: server.url.origin,
        crossOrigin: false,
        challenge: CHALLENGE,
      });
    }
    expect(await approveNpmSecurityKey({ pageUrl, sign: async () => ({ credentialId: "other-key", signature: new Uint8Array(64) }), fetch })).toEqual({
      status: "unavailable",
      reason: "npm asked for a different security key",
    });
    expect(await approveNpmSecurityKey({ pageUrl, sign: async () => ({ credentialId: "cred-1", signature: new Uint8Array(63).fill(7) }), fetch })).toEqual({
      status: "unavailable",
      reason: "the organization's passkey could not answer npm",
    });
    expect(await approveNpmSecurityKey({ pageUrl: `${server.url.origin}/challenge`, sign, fetch })).toEqual({
      status: "unavailable",
      reason: "npm's security-key page is behind a challenge",
    });
    expect(await approveNpmSecurityKey({ pageUrl: "https://example.com/login", sign, fetch })).toEqual({
      status: "unavailable",
      reason: "npm's security-key page is not on www.npmjs.com",
    });
    expect(await approveNpmSecurityKey({ pageUrl: "nowhere", sign, fetch })).toEqual({
      status: "unavailable",
      reason: "npm's security-key page is not a URL this connector can answer",
    });
    expect(posted).toHaveLength(1);
  } finally {
    await server.stop(true);
  }
});

test("submitOrgPasskey signs through the organization's signer, and refuses when it is absent or failing", async () => {
  const passkey = await makePasskey("cred-1");
  const forms: Array<string> = [];
  const server = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    fetch: async (request) => {
      if (request.method === "GET") return html(page(NPM_RP_ID));
      const form = await request.text();
      forms.push(form);
      return (await passkey.answers(form)) ? json({ ok: true }) : new Response("bad signature", { status: 401 });
    },
  });
  const harness = {
    submit: actionGeneric({
      args: { organization: v.string(), pageUrl: v.string() },
      handler: async (ctx, args) => await submitOrgPasskey(ctx, { ...args, maybeCredentialId: Option.none() }),
    }),
  };
  const t = convexTest(schema, {
    "/convex/_generated/api.js": async () => ({}),
    "/convex/connection.ts": async () => connection,
    "/convex/passkeyReference.ts": async () => passkeyReference,
    "/convex/keys.ts": async () => passkey.functions,
    "/convex/harness.ts": async () => harness,
  });
  const own = `${server.url.origin}/auth/cli/1`;
  const submit = async (pageUrl: string): Promise<unknown> => t.action(makeFunctionReference<"action">("harness:submit"), { organization: "org-1", pageUrl });
  const mismatch = { submitted: false, reason: "npm's security-key page does not match the configured registry" };
  try {
    await withEnvironment({ NPM_REGISTRY_URL: server.url.origin }, async () => {
      // Posts nothing to npm when the organization's server gave no signer.
      expect(await submit(own)).toEqual({ submitted: false, reason: "the organization's passkey could not answer npm" });
      expect(forms).toEqual([]);

      // With the organization server's signer.
      const signer = await t.action(makeFunctionReference<"action", Record<string, never>, string>("keys:handle"), {});
      await t.mutation(makeFunctionReference<"mutation">("connection:configurePasskeySigner"), { organization: "org-1", signer, key: "npm-connector-key" });
      expect(await submit(own)).toEqual({ submitted: true, credentialId: "cred-1" });
      expect(passkey.asked).toEqual([{ key: "npm-connector-key", rpId: NPM_RP_ID, maybeCredentialId: Option.none(), byteLength: 69 }]);
      expect(forms).toHaveLength(1);

      // Submitting npm's form proves nothing yet: npm's result endpoint does.
      expect(await t.run(({ db }) => db.query("passkeyReferences").collect())).toEqual([]);

      // Refuses cleanly when the organization's server has no passkey registered for npm.
      passkey.server.isRegistered = false;
      expect(await submit(own)).toMatchObject({ submitted: false });
      passkey.server.isRegistered = true;

      // A loopback registry never answers a live www.npmjs.com page, and the live one never a loopback page.
      expect(await submit("https://www.npmjs.com/auth/cli/1")).toEqual(mismatch);
    });
    expect(await submit(own)).toEqual(mismatch);
    expect(forms).toHaveLength(1);
  } finally {
    await server.stop(true);
  }
});

test("derives and validates npm TFA setup deep links and onboarding instructions", () => {
  for (const account of ["acme-bot", "Acme_1.2-test", "a"]) {
    expect(isNpmAccountName(account)).toBe(true);
    expect(npmTfaSettingsUrl(account)).toEqual(Option.some(`https://www.npmjs.com/settings/${account}/tfa`));
  }
  expect(npmPasskeySetupInstructions("jive-sh")).toBe("Click Add Security Key and choose Jive (jive-sh)");
  expect(npmPasskeySetupOf({ account: "acme-bot", organization: "jive-sh" })).toEqual(
    Option.some({
      rpId: NPM_RP_ID,
      account: "acme-bot",
      tfaSetupUrl: "https://www.npmjs.com/settings/acme-bot/tfa",
      instructions: "Click Add Security Key and choose Jive (jive-sh)",
    }),
  );

  for (const invalid of ["", ".", "..", ".hidden", "-dash", "_under", "@acme", "a/b", "a?x=1", "a#frag", "a%2fb", "a b", "../admin", "a".repeat(201)]) {
    expect(isNpmAccountName(invalid)).toBe(false);
    expect(npmTfaSettingsUrl(invalid)).toEqual(Option.none());
    expect(npmPasskeySetupOf({ account: invalid, organization: "jive-sh" })).toEqual(Option.none());
  }
  for (const invalid of ["", "   ", "org\nline", "a".repeat(201)]) {
    expect(npmPasskeySetupOf({ account: "acme-bot", organization: invalid })).toEqual(Option.none());
  }
});

test("base64url gives back the bytes it was made of, and none for anything else", () => {
  for (const length of [1, 2, 3, 4, 255]) {
    const bytes = Uint8Array.from({ length }, (_, index) => 255 - index);
    expect(bytesOfBase64Url(toBase64Url(bytes))).toEqual(Option.some(bytes));
  }
  for (const text of ["", "a", "ab=", "a+b", "a b", "A".repeat(4097)]) expect(bytesOfBase64Url(text)).toEqual(Option.none());
});

describe("rawEcdsaToDer", () => {
  /** A raw signature of these last bytes of r and s, zeros in front. */
  const raw = (r: ReadonlyArray<number>, s: ReadonlyArray<number>) =>
    Uint8Array.from([...new Array<number>(32 - r.length).fill(0), ...r, ...new Array<number>(32 - s.length).fill(0), ...s]);

  test("puts a zero in front of a high first byte, and drops leading zeros", () => {
    const r = [0x80, ...new Array<number>(30).fill(0), 0x01];
    const s = [0xff, ...new Array<number>(30).fill(0), 0x02];
    expect([...rawEcdsaToDer(raw(r, s))]).toEqual([0x30, 70, 0x02, 33, 0x00, ...r, 0x02, 33, 0x00, ...s]);
    expect([...rawEcdsaToDer(raw([0x7f, 0x10, 0x20], [0x80, 0x05]))]).toEqual([0x30, 0x0a, 0x02, 0x03, 0x7f, 0x10, 0x20, 0x02, 0x03, 0x00, 0x80, 0x05]);
    // Zero is a single 0x00 byte.
    expect([...rawEcdsaToDer(raw([], []))]).toEqual([0x30, 0x06, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00]);
  });

  test("refuses anything but 64 bytes, a DER signature among them", () => {
    for (const length of [0, 32, 63, 65, 70, 72])
      expect(() => rawEcdsaToDer(new Uint8Array(length).fill(0x30))).toThrow("Expected 64-byte raw P-256 ECDSA signature");
  });

  test("makes signatures Node's DER verifier accepts, with and without the zero in front", async () => {
    const passkey = await makePasskey("cred-1");
    const lengths = new Set<number>();
    for (let index = 0; index < 24; index += 1) {
      const payload = new TextEncoder().encode(`webauthn-payload-${index}`);
      const der = rawEcdsaToDer(await passkey.sign(payload));
      lengths.add(der.length);
      expect(passkey.verifies(payload, der)).toBe(true);
    }
    expect(lengths.size).toBeGreaterThan(1);
  });
});

describe("the page's cookies", () => {
  const sign = async () => ({ credentialId: "cred-1", signature: new Uint8Array(64).fill(9) });
  const withCookies = (text: string, cookies: ReadonlyArray<string>) => {
    const answer = html(text);
    for (const cookie of cookies) answer.headers.append("set-cookie", cookie);
    return answer;
  };
  /** npm's site, answered by the test: its page, and a form that keeps the cookies it was posted. */
  const site = (served: () => Response) => {
    const cookies: Array<Option.Option<string>> = [];
    const send = npmSite(served, (form) => {
      cookies.push(headerOf(form, "cookie"));
      return json({ ok: true });
    });
    return { cookies, send };
  };
  const pageUrl = "https://www.npmjs.com/auth/cli/1";

  test("go back with the form, each by its name and value alone", async () => {
    const { cookies, send } = site(() =>
      withCookies(page(NPM_RP_ID), [
        "_cs=csrf-cookie-1; Path=/; HttpOnly; Secure; SameSite=Lax",
        "spiferack=sess-2; Path=/; Expires=Wed, 21 Oct 2026 07:28:00 GMT",
        "token=abc==; Path=/",
      ]),
    );
    expect(await approveNpmSecurityKey({ pageUrl, sign, fetch: send })).toEqual({ status: "submitted" });
    expect(cookies).toEqual([Option.some("_cs=csrf-cookie-1; spiferack=sess-2; token=abc==")]);
  });

  test("are read from one header in a runtime that can't list them", async () => {
    const { cookies, send } = site(() => {
      const answer = html(page(NPM_RP_ID));
      answer.headers.append("set-cookie", "_cs=csrf-fallback; Path=/; Expires=Wed, 21 Oct 2026 07:28:00 GMT, sid=sess-fallback; HttpOnly");
      Object.defineProperty(answer.headers, "getSetCookie", { value: "not a function" });
      return answer;
    });
    expect(await approveNpmSecurityKey({ pageUrl, sign, fetch: send })).toEqual({ status: "submitted" });
    expect(cookies).toEqual([Option.some("_cs=csrf-fallback; sid=sess-fallback")]);
  });

  test("never go to another site, whose form isn't answered", async () => {
    const { cookies, send } = site(() =>
      withCookies(page(NPM_RP_ID).replace("/login/security-key", "https://evil.example/login/security-key"), ["_cs=secret-cookie; Path=/; HttpOnly"]),
    );
    expect(await approveNpmSecurityKey({ pageUrl, sign, fetch: send })).toEqual({
      status: "unavailable",
      reason: "npm's security-key form posts somewhere other than its page",
    });
    expect(cookies).toEqual([]);
  });
});
