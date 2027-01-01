import { verify } from "node:crypto";
import { describe, expect, test } from "bun:test";
import { Array as Arr, Effect, Option } from "effect";
import { Base64Url } from "effect/encoding";
import { createLocalJWKSet, exportJWK, generateKeyPair, jwtVerify, SignJWT } from "jose";
import type { SystemFailure } from "jive-abstract-connector";
import { GITHUB_ACTIONS_ISSUER, verifyNpmPublishJob } from "../src/component/npm/githubIdToken";
import { buildOrganizationPasskeyAssertionWithSigner, type PasskeySignerAdapter, type PasskeySignRequest } from "../src/component/npm/orgPasskey";
import { DEFAULT_NPM_REGISTRY_URL, registryUrlOf } from "../src/component/npm/registryUrl";
import { withEnvironment } from "./environment";

const CHALLENGE = Uint8Array.from({ length: 32 }, (_, index) => index + 1);

async function makeInMemorySigner(input: { readonly configuredOrganization: string; readonly credentialId: string }) {
  const { privateKey, publicKey } = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  const publicKeySpki = Buffer.from(await crypto.subtle.exportKey("spki", publicKey)).toString("base64");
  const pem = `-----BEGIN PUBLIC KEY-----\n${publicKeySpki}\n-----END PUBLIC KEY-----\n`;
  const requests: Array<PasskeySignRequest> = [];
  const state = {
    maybeFailure: Option.none<SystemFailure>(),
    maybeRawSignature: Option.none<Uint8Array<ArrayBuffer>>(),
  };

  const adapter: PasskeySignerAdapter = {
    isConfigured: async (organization) => organization === input.configuredOrganization,
    sign: (request) => {
      requests.push(request);
      if (Option.isSome(state.maybeFailure)) return Effect.fail(state.maybeFailure.value);
      if (Option.isSome(state.maybeRawSignature)) {
        return Effect.succeed({ credentialId: input.credentialId, signature: state.maybeRawSignature.value.buffer });
      }
      return Effect.promise(async () => ({
        credentialId: input.credentialId,
        signature: await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, privateKey, request.signedBytes),
      }));
    },
  };

  const verifies = (bytes: Uint8Array, derSignature: Uint8Array): boolean => verify("sha256", bytes, { key: pem, dsaEncoding: "der" }, derSignature);

  return { adapter, requests, state, verifies };
}

describe("buildOrganizationPasskeyAssertionWithSigner", () => {
  test("builds and signs a WebAuthn assertion with an in-memory PasskeySignerAdapter without Convex", async () => {
    const signer = await makeInMemorySigner({ configuredOrganization: "org-1", credentialId: "cred-1" });
    expect(await signer.adapter.isConfigured("org-1")).toBe(true);
    expect(await signer.adapter.isConfigured("other-org")).toBe(false);

    const assertion = await Effect.runPromise(
      buildOrganizationPasskeyAssertionWithSigner(signer.adapter, {
        organization: "org-1",
        rpId: "www.npmjs.com",
        origin: "https://www.npmjs.com",
        challenge: CHALLENGE,
        maybeCredentialId: Option.some("cred-hint"),
      }),
    );

    expect(assertion.credentialId).toBe("cred-1");
    expect(JSON.parse(new TextDecoder().decode(assertion.clientDataJSON))).toEqual({
      type: "webauthn.get",
      challenge: Base64Url.encode(CHALLENGE),
      origin: "https://www.npmjs.com",
      crossOrigin: false,
    });

    const expectedRpIdHash = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode("www.npmjs.com")));
    expect(assertion.authenticatorData.byteLength).toBe(37);
    expect(Buffer.from(assertion.authenticatorData.subarray(0, 32)).equals(expectedRpIdHash)).toBe(true);
    expect([...assertion.authenticatorData.subarray(32)]).toEqual([0x05, 0, 0, 0, 0]);

    const clientDataHash = new Uint8Array(await crypto.subtle.digest("SHA-256", assertion.clientDataJSON));
    const expectedSignedBytes = Buffer.concat([assertion.authenticatorData, clientDataHash]);
    expect(signer.requests).toHaveLength(1);
    const request = Option.getOrThrow(Arr.head(signer.requests));
    expect(request.organization).toBe("org-1");
    expect(request.rpId).toBe("www.npmjs.com");
    expect(request.maybeCredentialId).toEqual(Option.some("cred-hint"));
    expect(request.signedBytes.byteLength).toBe(69);
    expect(Buffer.from(request.signedBytes).equals(expectedSignedBytes)).toBe(true);

    // DER-encoded ECDSA signature begins with ASN.1 SEQUENCE tag 0x30 and verifies against the P-256 public key.
    expect(Option.fromUndefinedOr(assertion.signature.at(0))).toEqual(Option.some(0x30));
    expect(signer.verifies(expectedSignedBytes, assertion.signature)).toBe(true);

    // Subdomain origin matching parent rpId is permitted by WebAuthn.
    const subdomainAssertion = await Effect.runPromise(
      buildOrganizationPasskeyAssertionWithSigner(signer.adapter, {
        organization: "org-1",
        rpId: "npmjs.com",
        origin: "https://www.npmjs.com",
        challenge: CHALLENGE,
        maybeCredentialId: Option.none(),
      }),
    );
    const parentRpIdHash = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode("npmjs.com")));
    expect(Buffer.from(subdomainAssertion.authenticatorData.subarray(0, 32)).equals(parentRpIdHash)).toBe(true);
  });

  test("refuses invalid rpId or non-https/off-site origins before invoking the signer", async () => {
    const signer = await makeInMemorySigner({ configuredOrganization: "org-1", credentialId: "cred-1" });
    const invalidCases: ReadonlyArray<{ readonly rpId: string; readonly origin: string }> = [
      { rpId: "www.npmjs.com", origin: "http://www.npmjs.com" },
      { rpId: "www.npmjs.com", origin: "https://evil.example" },
      { rpId: "www.npmjs.com", origin: "https://www.npmjs.com/path" },
      { rpId: "www.npmjs.com", origin: "https://www.npmjs.com:8443" },
      { rpId: "www.npmjs.com", origin: "not-a-url" },
      { rpId: "evil.example", origin: "https://www.npmjs.com" },
      { rpId: "https://www.npmjs.com", origin: "https://www.npmjs.com" },
    ];

    for (const { rpId, origin } of invalidCases) {
      const result = await Effect.runPromise(
        Effect.result(
          buildOrganizationPasskeyAssertionWithSigner(signer.adapter, {
            organization: "org-1",
            rpId,
            origin,
            challenge: CHALLENGE,
            maybeCredentialId: Option.none(),
          }),
        ),
      );
      expect(result._tag).toBe("Failure");
      if (result._tag !== "Failure") throw new Error("expected origin validation failure");
      expect(result.failure).toEqual({
        _tag: "SystemFailure",
        message: `${origin} is no https origin of ${rpId}`,
        maybeCode: Option.none(),
      });
    }
    expect(signer.requests).toHaveLength(0);
  });

  test("propagates signer refusals and rejects non-64-byte raw ECDSA signatures", async () => {
    const signer = await makeInMemorySigner({ configuredOrganization: "org-1", credentialId: "cred-1" });
    const refusal: SystemFailure = {
      _tag: "SystemFailure",
      message: "rpId not approved for organization",
      maybeCode: Option.some("rpIdRefused"),
    };
    signer.state.maybeFailure = Option.some(refusal);

    const refused = await Effect.runPromise(
      Effect.result(
        buildOrganizationPasskeyAssertionWithSigner(signer.adapter, {
          organization: "org-1",
          rpId: "www.npmjs.com",
          origin: "https://www.npmjs.com",
          challenge: CHALLENGE,
          maybeCredentialId: Option.none(),
        }),
      ),
    );
    expect(refused._tag).toBe("Failure");
    if (refused._tag !== "Failure") throw new Error("expected signer refusal");
    expect(refused.failure).toEqual(refusal);

    signer.state.maybeFailure = Option.none();
    for (const length of [0, 32, 63, 65]) {
      signer.state.maybeRawSignature = Option.some(new Uint8Array(new ArrayBuffer(length)).fill(7));
      const malformed = await Effect.runPromise(
        Effect.result(
          buildOrganizationPasskeyAssertionWithSigner(signer.adapter, {
            organization: "org-1",
            rpId: "www.npmjs.com",
            origin: "https://www.npmjs.com",
            challenge: CHALLENGE,
            maybeCredentialId: Option.none(),
          }),
        ),
      );
      expect(malformed._tag).toBe("Failure");
      if (malformed._tag !== "Failure") throw new Error("expected malformed signature failure");
      expect(malformed.failure).toEqual({
        _tag: "SystemFailure",
        message: "the organization's passkey for www.npmjs.com gave no P-256 signature",
        maybeCode: Option.none(),
      });
    }
  });
});

describe("registryUrlOf", () => {
  test("defaults to registry.npmjs.org and normalizes valid explicit URLs without reading env", async () => {
    await withEnvironment({ NPM_REGISTRY_URL: "https://ignored.example" }, async () => {
      expect(registryUrlOf(Option.none())).toEqual(Option.some(DEFAULT_NPM_REGISTRY_URL));
      expect(registryUrlOf(Option.some("https://registry.npmjs.org"))).toEqual(Option.some("https://registry.npmjs.org"));
      expect(registryUrlOf(Option.some("https://registry.npmjs.org/"))).toEqual(Option.some("https://registry.npmjs.org"));
      expect(registryUrlOf(Option.some("https://registry.example.com/npm///"))).toEqual(Option.some("https://registry.example.com/npm"));
      expect(registryUrlOf(Option.some("http://127.0.0.1:4873/"))).toEqual(Option.some("http://127.0.0.1:4873"));
      expect(registryUrlOf(Option.some("http://localhost:4873"))).toEqual(Option.some("http://localhost:4873"));
    });
  });

  test("rejects invalid, non-HTTP, non-loopback HTTP, credentialed, query/fragment, and control-char URLs", () => {
    for (const invalid of [
      "",
      "   ",
      "not-a-url",
      "ftp://registry.npmjs.org",
      "file:///etc/passwd",
      "javascript:alert(1)",
      "http://registry.npmjs.org",
      "https://user:pass@registry.npmjs.org",
      "https://registry.npmjs.org?a=1",
      "https://registry.npmjs.org#frag",
      "https://registry.npmjs.org\n",
      " https://registry.npmjs.org ",
    ]) {
      expect(registryUrlOf(Option.some(invalid))).toEqual(Option.none());
    }
  });
});

describe("verifyNpmPublishJob with explicit maybeJwksUrl", () => {
  test("fetches keys from an explicit JWKS URL without reading env and rejects invalid JWKS URLs", async () => {
    const github = await generateKeyPair("RS256", { extractable: true });
    const jwk = { ...(await exportJWK(github.publicKey)), kid: "key-1", alg: "RS256", use: "sig" };
    let jwksHits = 0;
    const server = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      fetch: (request) => {
        if (new URL(request.url).pathname === "/.well-known/jwks") {
          jwksHits += 1;
          return Response.json({ keys: [jwk] });
        }
        return new Response("not found", { status: 404 });
      },
    });
    const baseClaims = {
      repository: "jive-sh/example",
      environment: "latest",
      workflow_ref: "jive-sh/example/.github/workflows/pipeline.yml@refs/heads/main",
      job_workflow_ref: "jive-sh/jive/.github/workflows/reusable-pipeline.yml@refs/heads/main",
      repository_id: "101",
      repository_owner_id: "42",
      check_run_id: "201",
      run_id: "301",
      run_attempt: "1",
      ref: "refs/heads/main",
      ref_protected: "true",
      event_name: "push",
      runner_environment: "github-hosted",
    };
    const now = Math.floor(Date.now() / 1000);
    const jiveToken = await new SignJWT(baseClaims)
      .setProtectedHeader({ alg: "RS256", kid: "key-1" })
      .setIssuer(GITHUB_ACTIONS_ISSUER)
      .setAudience("https://api.jive.sh")
      .setIssuedAt(now)
      .setExpirationTime(now + 300)
      .sign(github.privateKey);
    const npmToken = await new SignJWT(baseClaims)
      .setProtectedHeader({ alg: "RS256", kid: "key-1" })
      .setIssuer(GITHUB_ACTIONS_ISSUER)
      .setAudience("npm:registry.npmjs.org")
      .setIssuedAt(now)
      .setExpirationTime(now + 300)
      .sign(github.privateKey);
    const { payload } = await jwtVerify(jiveToken, createLocalJWKSet({ keys: [jwk] }), {
      issuer: GITHUB_ACTIONS_ISSUER,
      audience: "https://api.jive.sh",
    });

    try {
      const verified = await Effect.runPromise(
        Effect.result(
          verifyNpmPublishJob(
            {
              verifiedJiveIdentity: { ...payload, issuer: GITHUB_ACTIONS_ISSUER },
              idToken: npmToken,
              maybeKeys: Option.none(),
            },
            Option.some(`${server.url.origin}/.well-known/jwks`),
          ),
        ),
      );
      expect(verified).toMatchObject({
        _tag: "Success",
        success: {
          repositoryId: "101",
          repositoryOwnerId: "42",
          repository: { owner: "jive-sh", name: "example" },
          workflowFile: "pipeline.yml",
          environment: "latest",
        },
      });
      expect(jwksHits).toBeGreaterThanOrEqual(1);

      const invalidJwks = await Effect.runPromise(
        Effect.result(
          verifyNpmPublishJob(
            {
              verifiedJiveIdentity: { ...payload, issuer: GITHUB_ACTIONS_ISSUER },
              idToken: npmToken,
              maybeKeys: Option.none(),
            },
            Option.some("not-a-url"),
          ),
        ),
      );
      expect(invalidJwks._tag).toBe("Failure");
    } finally {
      await server.stop(true);
    }
  });
});
