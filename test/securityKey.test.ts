import { describe, expect, test } from "bun:test";
import { convexTest } from "convex-test";
import { actionGeneric, makeFunctionReference } from "convex/server";
import { v } from "convex/values";
import { Array as Arr, Effect, Option } from "effect";
import { Base64Url } from "effect/encoding";
import { buildOrganizationPasskeyAssertion, passkeySiteUrl, rawEcdsaToDer, type OrganizationPasskeyAssertion } from "jive-abstract-connector";
import * as connection from "../src/component/connection";
import { submitOrgPasskey } from "../src/component/npm/orgPasskey";
import * as passkeyReference from "../src/component/passkeyReference";
import schema from "../src/component/schema";
import { npmSystem } from "../src/component/system";
import {
  approveNpmSecurityKey,
  isNpmAccountName,
  NPM_RP_ID,
  npmPasskeySetupInstructions,
  npmPasskeySetupOf,
  npmTfaSettingsPathSegments,
  npmTfaSettingsUrl,
  type NpmSecurityKeyChallenge,
} from "../src/npmSecurityKey";
import { withEnvironment } from "./environment";
import { bodyOf, headerOf, json } from "./json";
import { asking, bytesOf, CHALLENGE, Form, html, makePasskey, npmSite, pageWith, withNpmSite } from "./passkey";

const NPM_ORIGIN = `https://${NPM_RP_ID}`;
const NPM_AUTH_PAGE = `${NPM_ORIGIN}/auth/cli/1`;

const page = (rpId = NPM_RP_ID, keys: ReadonlyArray<string> = ["cred-1"]) =>
  pageWith({
    ...asking(rpId, keys),
    errorCount: 4,
    isTfaEscalation: false,
    isNewPublishAuthEscalation: true,
    isNewPasswordResetFlowEscalation: false,
    originalUrl: "/settings",
  });

const fakeAssertion = (credentialId = "cred-1", signature = new Uint8Array(64).fill(7)): OrganizationPasskeyAssertion => ({
  credentialId,
  clientDataJSON: new TextEncoder().encode(JSON.stringify({ type: "webauthn.get", challenge: CHALLENGE, origin: NPM_ORIGIN, crossOrigin: false })),
  authenticatorData: new Uint8Array(37).fill(5),
  signature: Option.getOrThrow(rawEcdsaToDer(signature)),
});

test("posts npm's webauthn form on https://www.npmjs.com and refuses challenges, wrong keys, and non-https or off-site URLs", async () => {
  const posted: Array<{ readonly headers: Headers; readonly body: string }> = [];
  const requested: Array<NpmSecurityKeyChallenge> = [];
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
  const assertion = fakeAssertion();
  const sign = async (request: NpmSecurityKeyChallenge): Promise<OrganizationPasskeyAssertion> => {
    requested.push(request);
    return assertion;
  };
  try {
    await withNpmSite(server.url.origin, async () => {
      expect(await approveNpmSecurityKey({ pageUrl: NPM_AUTH_PAGE, sign, fetch })).toEqual({ status: "submitted" });
      expect(requested).toEqual([{ rpId: NPM_RP_ID, origin: NPM_ORIGIN, challenge: bytesOf(CHALLENGE) }]);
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
        expect(response.signature).toBe(Base64Url.encode(assertion.signature));
        expect(response.authenticatorData).toBe(Base64Url.encode(assertion.authenticatorData));
        expect(JSON.parse(new TextDecoder().decode(bytesOf(response.clientDataJSON)))).toMatchObject({
          type: "webauthn.get",
          origin: NPM_ORIGIN,
          crossOrigin: false,
          challenge: CHALLENGE,
        });
      }

      expect(await approveNpmSecurityKey({ pageUrl: NPM_AUTH_PAGE, sign: async () => fakeAssertion("other-key"), fetch })).toEqual({
        status: "unavailable",
        reason: "npm asked for a different security key",
      });
      expect(
        await approveNpmSecurityKey({
          pageUrl: NPM_AUTH_PAGE,
          sign: async () => {
            throw new Error("bad signature");
          },
          fetch,
        }),
      ).toEqual({
        status: "unavailable",
        reason: "the organization's passkey could not answer npm",
      });
      expect(await approveNpmSecurityKey({ pageUrl: `${NPM_ORIGIN}/challenge`, sign, fetch })).toEqual({
        status: "unavailable",
        reason: "npm's security-key page is behind a challenge",
      });

      const signedCount = requested.length;
      for (const badUrl of [
        `${server.url.origin}/auth/cli/1`,
        "http://localhost:4873/auth/cli/1",
        "http://www.npmjs.com/auth/cli/1",
        "https://example.com/login",
        "https://www.npmjs.com:8443/auth/cli/1",
        "https://user@www.npmjs.com/auth/cli/1",
        "https://www.npmjs.com/auth/cli/1#frag",
      ]) {
        expect(await approveNpmSecurityKey({ pageUrl: badUrl, sign, fetch })).toEqual({
          status: "unavailable",
          reason: "npm's security-key page is not on www.npmjs.com",
        });
      }
      expect(await approveNpmSecurityKey({ pageUrl: "nowhere", sign, fetch })).toEqual({
        status: "unavailable",
        reason: "npm's security-key page is not a URL this connector can answer",
      });
      expect(requested).toHaveLength(signedCount);
      expect(posted).toHaveLength(1);
    });
  } finally {
    await server.stop(true);
  }
});

test("submitOrgPasskey signs through buildOrganizationPasskeyAssertion, enforces rpId/origin/passkeySites, and handles credentialId", async () => {
  const passkey = await makePasskey("cred-1");
  const forms: Array<string> = [];
  let servedRpId = NPM_RP_ID;
  const server = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    fetch: async (request) => {
      if (request.method === "GET") return html(page(servedRpId));
      const form = await request.text();
      forms.push(form);
      return (await passkey.answers(form)) ? json({ ok: true }) : new Response("bad signature", { status: 401 });
    },
  });
  const harness = {
    submit: actionGeneric({
      args: { organization: v.string(), pageUrl: v.string(), credentialId: v.optional(v.string()) },
      handler: async (ctx, args) =>
        await submitOrgPasskey(ctx, {
          organization: args.organization,
          pageUrl: args.pageUrl,
          maybeCredentialId: Option.fromUndefinedOr(args.credentialId),
        }),
    }),
    buildAssertion: actionGeneric({
      args: { organization: v.string(), rpId: v.string(), origin: v.string() },
      handler: async (ctx, args) => {
        const result = await Effect.runPromise(
          Effect.result(
            buildOrganizationPasskeyAssertion(ctx, {
              organization: args.organization,
              rpId: args.rpId,
              origin: args.origin,
              challenge: bytesOf(CHALLENGE),
              maybeCredentialId: Option.none(),
            }),
          ),
        );
        return result._tag === "Success" ? { ok: true, credentialId: result.success.credentialId } : { ok: false, message: result.failure.message };
      },
    }),
  };
  const t = convexTest(schema, {
    "/convex/_generated/api.js": async () => ({}),
    "/convex/connection.ts": async () => connection,
    "/convex/passkeyReference.ts": async () => passkeyReference,
    "/convex/keys.ts": async () => passkey.functions,
    "/convex/harness.ts": async () => harness,
  });
  const submit = async (pageUrl: string, maybeCredentialId: Option.Option<string> = Option.none()): Promise<unknown> =>
    t.action(makeFunctionReference<"action">("harness:submit"), {
      organization: "org-1",
      pageUrl,
      ...Option.match(maybeCredentialId, { onNone: () => ({}), onSome: (credentialId) => ({ credentialId }) }),
    });
  const buildAssertion = async (rpId: string, origin: string): Promise<unknown> =>
    t.action(makeFunctionReference<"action">("harness:buildAssertion"), { organization: "org-1", rpId, origin });

  try {
    await withNpmSite(server.url.origin, () =>
      withEnvironment({ NPM_REGISTRY_URL: server.url.origin }, async () => {
        // Posts nothing to npm when the organization's server gave no signer.
        expect(await submit(NPM_AUTH_PAGE)).toEqual({ submitted: false, reason: "the organization's passkey could not answer npm" });
        expect(forms).toEqual([]);

        // With the organization server's signer.
        const signer = await t.action(makeFunctionReference<"action", Record<string, never>, string>("keys:handle"), {});
        await t.mutation(makeFunctionReference<"mutation">("connection:configurePasskeySigner"), {
          organization: "org-1",
          signer,
          key: "npm-connector-key",
        });
        expect(await submit(NPM_AUTH_PAGE)).toEqual({ submitted: true, credentialId: "cred-1" });
        expect(passkey.asked).toEqual([{ key: "npm-connector-key", rpId: NPM_RP_ID, maybeCredentialId: Option.none(), byteLength: 69 }]);
        expect(forms).toHaveLength(1);

        // Submitting npm's form proves nothing yet: npm's result endpoint does.
        expect(await t.run(({ db }) => db.query("passkeyReferences").withIndex("by_creation_time").take(256))).toEqual([]);

        // Credential ID handling: noted passkey reference is used when none is passed, and explicit input takes precedence.
        await t.mutation(makeFunctionReference<"mutation">("passkeyReference:note"), { organization: "org-1", passkeyId: "noted-cred" });
        expect(await submit(NPM_AUTH_PAGE)).toEqual({ submitted: true, credentialId: "cred-1" });
        expect(Arr.last(passkey.asked)).toEqual(
          Option.some({ key: "npm-connector-key", rpId: NPM_RP_ID, maybeCredentialId: Option.some("noted-cred"), byteLength: 69 }),
        );
        expect(await submit(NPM_AUTH_PAGE, Option.some("explicit-cred"))).toEqual({ submitted: true, credentialId: "cred-1" });
        expect(Arr.last(passkey.asked)).toEqual(
          Option.some({ key: "npm-connector-key", rpId: NPM_RP_ID, maybeCredentialId: Option.some("explicit-cred"), byteLength: 69 }),
        );

        // Refuses non-64-byte raw ECDSA signatures via rawEcdsaToDer inside buildOrganizationPasskeyAssertion.
        passkey.server.maybeRawSignature = Option.some(new Uint8Array(63).fill(7));
        expect(await submit(NPM_AUTH_PAGE)).toEqual({ submitted: false, reason: "the organization's passkey could not answer npm" });
        passkey.server.maybeRawSignature = Option.none();

        // Refuses cleanly when the organization's server has no passkey registered for npm.
        passkey.server.isRegistered = false;
        expect(await submit(NPM_AUTH_PAGE)).toMatchObject({ submitted: false });
        passkey.server.isRegistered = true;

        // Server passkeySites check: ceremony naming parent rpId "npmjs.com" passes WebAuthn origin check but is rejected by the server signer.
        const askedBeforeParentRpId = passkey.asked.length;
        servedRpId = "npmjs.com";
        expect(await submit(NPM_AUTH_PAGE)).toEqual({ submitted: false, reason: "the organization's passkey could not answer npm" });
        expect(passkey.asked).toHaveLength(askedBeforeParentRpId + 1);
        expect(Arr.last(passkey.asked)).toEqual(Option.some(expect.objectContaining({ rpId: "npmjs.com" })));

        // rpId / origin mismatch is refused by buildOrganizationPasskeyAssertion BEFORE calling the server signer.
        const askedBeforeEvilRpId = passkey.asked.length;
        servedRpId = "evil.example";
        expect(await submit(NPM_AUTH_PAGE)).toEqual({ submitted: false, reason: "the organization's passkey could not answer npm" });
        expect(passkey.asked).toHaveLength(askedBeforeEvilRpId);
        servedRpId = NPM_RP_ID;

        // Non-https and off-site origins are refused BEFORE calling the server signer.
        for (const badOrigin of [`${server.url.origin}`, "http://www.npmjs.com", "https://evil.example", "https://www.npmjs.com/path"]) {
          expect(await buildAssertion(NPM_RP_ID, badOrigin)).toEqual({ ok: false, message: `${badOrigin} is no https origin of ${NPM_RP_ID}` });
        }
        for (const badPage of [`${server.url.origin}/auth/cli/1`, "http://www.npmjs.com/auth/cli/1", "https://evil.example/auth/cli/1"]) {
          expect(await submit(badPage)).toEqual({ submitted: false, reason: "npm's security-key page is not on www.npmjs.com" });
        }
        expect(passkey.asked).toHaveLength(askedBeforeEvilRpId);
        expect(forms).toHaveLength(3);
      }),
    );
  } finally {
    await server.stop(true);
  }
});

test("derives and validates npm TFA setup deep links via passkeySiteUrl and organizationPasskeyStep", () => {
  const step = Option.getOrThrow(Arr.head(npmSystem.setupSteps));
  expect(step._tag).toBe("OrganizationPasskey");
  if (step._tag !== "OrganizationPasskey") throw new Error("expected OrganizationPasskey setup step");
  expect(step.step).toBe("passkey");
  expect(step.rpId).toBe(NPM_RP_ID);

  for (const account of ["acme-bot", "Acme_1.2-test", "a"]) {
    expect(isNpmAccountName(account)).toBe(true);
    expect(npmTfaSettingsPathSegments(account)).toEqual(Option.some(["settings", account, "tfa"]));
    expect(npmTfaSettingsUrl(account)).toEqual(Option.some(`https://www.npmjs.com/settings/${account}/tfa`));
    expect(step.guide({ organization: "jive-sh", account: { id: account, name: account } })).toEqual({
      instructions: "Click Add Security Key and choose Jive (jive-sh)",
      maybeUrl: Option.some(`https://www.npmjs.com/settings/${account}/tfa`),
    });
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
    expect(npmTfaSettingsPathSegments(invalid)).toEqual(Option.none());
    expect(npmTfaSettingsUrl(invalid)).toEqual(Option.none());
    expect(npmPasskeySetupOf({ account: invalid, organization: "jive-sh" })).toEqual(Option.none());
    expect(step.guide({ organization: "jive-sh", account: { id: invalid, name: invalid } })).toEqual({
      instructions: "Click Add Security Key and choose Jive (jive-sh)",
      maybeUrl: Option.none(),
    });
  }
  for (const invalid of ["", "   ", "org\nline", "a".repeat(201)]) {
    expect(npmPasskeySetupOf({ account: "acme-bot", organization: invalid })).toEqual(Option.none());
  }

  // Same-origin settings URL safety via passkeySiteUrl: encodes segment characters and refuses traversal or non-hostname rpId.
  expect(passkeySiteUrl({ rpId: NPM_RP_ID, pathSegments: ["settings", "user@example/a?b#c", "tfa"] })).toEqual(
    Option.some("https://www.npmjs.com/settings/user%40example%2Fa%3Fb%23c/tfa"),
  );
  for (const badSegments of [[""], ["settings", ".", "tfa"], ["settings", "..", "tfa"], ["settings", "a\nb", "tfa"]]) {
    expect(passkeySiteUrl({ rpId: NPM_RP_ID, pathSegments: badSegments })).toEqual(Option.none());
  }
  for (const badRpId of ["https://www.npmjs.com", "www.npmjs.com:443", "www.npmjs.com/path", "user@www.npmjs.com"]) {
    expect(passkeySiteUrl({ rpId: badRpId, pathSegments: ["settings", "acme-bot", "tfa"] })).toEqual(Option.none());
  }
});

test("rawEcdsaToDer from jive-abstract-connector makes DER signatures Node verifies across real P-256 signatures", async () => {
  const passkey = await makePasskey("cred-1");
  const lengths = new Set<number>();
  for (let index = 0; index < 24; index += 1) {
    const payload = new TextEncoder().encode(`webauthn-payload-${index}`);
    const der = Option.getOrThrow(rawEcdsaToDer(await passkey.sign(payload)));
    lengths.add(der.length);
    expect(passkey.verifies(payload, der)).toBe(true);
  }
  expect(lengths.size).toBeGreaterThan(1);
  for (const length of [0, 32, 63, 65, 70, 72]) {
    expect(rawEcdsaToDer(new Uint8Array(length).fill(0x30))).toEqual(Option.none());
  }
});

describe("the page's cookies", () => {
  const sign = async () => fakeAssertion();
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

  test("go back with the form, each by its name and value alone", async () => {
    const { cookies, send } = site(() =>
      withCookies(page(NPM_RP_ID), [
        "_cs=csrf-cookie-1; Path=/; HttpOnly; Secure; SameSite=Lax",
        "spiferack=sess-2; Path=/; Expires=Wed, 21 Oct 2026 07:28:00 GMT",
        "token=abc==; Path=/",
      ]),
    );
    expect(await approveNpmSecurityKey({ pageUrl: NPM_AUTH_PAGE, sign, fetch: send })).toEqual({ status: "submitted" });
    expect(cookies).toEqual([Option.some("_cs=csrf-cookie-1; spiferack=sess-2; token=abc==")]);
  });

  test("are read from one header in a runtime that can't list them", async () => {
    const { cookies, send } = site(() => {
      const answer = html(page(NPM_RP_ID));
      answer.headers.append("set-cookie", "_cs=csrf-fallback; Path=/; Expires=Wed, 21 Oct 2026 07:28:00 GMT, sid=sess-fallback; HttpOnly");
      Object.defineProperty(answer.headers, "getSetCookie", { value: "not a function" });
      return answer;
    });
    expect(await approveNpmSecurityKey({ pageUrl: NPM_AUTH_PAGE, sign, fetch: send })).toEqual({ status: "submitted" });
    expect(cookies).toEqual([Option.some("_cs=csrf-fallback; sid=sess-fallback")]);
  });

  test("never go to another site, whose form isn't answered or signed", async () => {
    let signed = false;
    const { cookies, send } = site(() =>
      withCookies(page(NPM_RP_ID).replace("/login/security-key", "https://evil.example/login/security-key"), ["_cs=secret-cookie; Path=/; HttpOnly"]),
    );
    expect(
      await approveNpmSecurityKey({
        pageUrl: NPM_AUTH_PAGE,
        sign: async () => {
          signed = true;
          return fakeAssertion();
        },
        fetch: send,
      }),
    ).toEqual({
      status: "unavailable",
      reason: "npm's security-key form posts somewhere other than its page",
    });
    expect(signed).toBe(false);
    expect(cookies).toEqual([]);
  });
});
