import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { Array as Arr, Effect, Option, pipe, Struct } from "effect";
import { exportJWK, generateKeyPair, SignJWT, createLocalJWKSet, jwtVerify, type JWTVerifyGetKey } from "jose";
import { GITHUB_ACTIONS_ISSUER, verifyIdToken, verifyNpmPublishJob } from "../src/component/npm/githubIdToken";
import { npmRegistryLayer } from "../src/component/npm/impl";
import { NpmRegistry } from "../src/component/npm/interface";
import { bearerOf, between, json } from "./json";

/** The job the server verified: jive-sh/example's pipeline.yml in environment `latest`. */
const expected = { repository: { owner: "jive-sh", name: "example" }, environment: "latest" };
const PRIVATE_TOKEN = "exchanged-token-for-one-package";

type Claims = Readonly<Record<string, unknown>>;
let keys: JWTVerifyGetKey;
interface Signed {
  readonly claims: Claims;
  readonly audience: string;
  readonly issuer: string;
  /** Seconds from now, or none for a token with no expiration. */
  readonly maybeExpiresIn: Option.Option<number>;
}
/** Signs GitHub's token for the job, with the claims, audience and lifetime `change` makes of the usual ones. */
let sign: ReturnType<typeof signer>;
let signWithOtherKey: ReturnType<typeof signer>;
const withClaims =
  (claims: Claims) =>
  (usual: Signed): Signed => ({ ...usual, claims: { ...usual.claims, ...claims } });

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

const signer =
  (privateKey: CryptoKey) =>
  (change: (usual: Signed) => Signed = (usual) => usual) => {
    const { claims, audience, issuer, maybeExpiresIn } = change({
      claims: baseClaims,
      audience: "npm:registry.npmjs.org",
      issuer: "https://token.actions.githubusercontent.com",
      maybeExpiresIn: Option.some(300),
    });
    const jwt = new SignJWT(claims).setProtectedHeader({ alg: "RS256", kid: "key-1" }).setIssuer(issuer).setAudience(audience).setIssuedAt();
    if (Option.isSome(maybeExpiresIn)) jwt.setExpirationTime(Math.floor(Date.now() / 1000) + maybeExpiresIn.value);
    return jwt.sign(privateKey);
  };

beforeAll(async () => {
  const github = await generateKeyPair("RS256", { extractable: true });
  const other = await generateKeyPair("RS256", { extractable: true });
  const jwk = { ...(await exportJWK(github.publicKey)), kid: "key-1", alg: "RS256", use: "sig" };
  keys = createLocalJWKSet({ keys: [jwk] });
  sign = signer(github.privateKey);
  signWithOtherKey = signer(other.privateKey);
});

const verify = (idToken: string) => Effect.runPromise(Effect.result(verifyIdToken({ idToken, expected, keys })));

describe("the ID token a job brings is checked against GitHub's keys before npm is asked", () => {
  test("a token GitHub signed for this repository, environment and workflow is accepted", async () => {
    expect((await verify(await sign()))._tag).toBe("Success");
  });

  test("owner and repository names ignore case, as npm's publishers do", async () => {
    expect((await verify(await sign(withClaims({ repository: "Jive-SH/Example" }))))._tag).toBe("Success");
  });

  test.each([
    { name: "another repository", claims: { repository: "jive-sh/other" } },
    {
      name: "a repository of three parts",
      claims: { repository: "jive-sh/example/x", workflow_ref: "jive-sh/example/x/.github/workflows/pipeline.yml@refs/heads/main" },
    },
    { name: "the workflow of another repository", claims: { workflow_ref: "jive-sh/another/.github/workflows/pipeline.yml@refs/heads/main" } },
    { name: "a workflow on another ref", claims: { workflow_ref: "jive-sh/example/.github/workflows/pipeline.yml@refs/heads/other" } },
    { name: "a workflow in a folder of its own", claims: { workflow_ref: "jive-sh/example/.github/workflows/x/pipeline.yml@refs/heads/main" } },
    { name: "another environment", claims: { environment: "preview" } },
    { name: "another workflow of the repository", claims: { workflow_ref: "jive-sh/example/.github/workflows/release.yml@refs/heads/main" } },
    { name: "a different shared workflow", claims: { job_workflow_ref: "jive-sh/jive/.github/workflows/other.yml@refs/heads/main" } },
    { name: "a different ref", claims: { ref: "refs/heads/other" } },
    { name: "an unprotected ref", claims: { ref_protected: "false" } },
    { name: "a pull request event", claims: { event_name: "pull_request_target" } },
    { name: "a self-hosted runner", claims: { runner_environment: "self-hosted" } },
  ])("refuses $name", async ({ claims }) => {
    expect((await verify(await sign(withClaims(claims))))._tag).toBe("Failure");
  });

  test("refuses a token with no repository claim", async () => {
    expect((await verify(await sign((usual) => ({ ...usual, claims: Struct.omit(baseClaims, ["repository"]) }))))._tag).toBe("Failure");
  });

  test("refuses a token for another audience (Jive's own)", async () => {
    expect((await verify(await sign((usual) => ({ ...usual, audience: "https://api.jive.sh" }))))._tag).toBe("Failure");
  });

  test("refuses another issuer", async () => {
    expect((await verify(await sign((usual) => ({ ...usual, issuer: "https://evil.example" }))))._tag).toBe("Failure");
  });

  test("refuses an expired token", async () => {
    expect((await verify(await sign((usual) => ({ ...usual, maybeExpiresIn: Option.some(-60) }))))._tag).toBe("Failure");
  });

  test("refuses a token without a signed expiration", async () => {
    expect((await verify(await sign((usual) => ({ ...usual, maybeExpiresIn: Option.none() }))))._tag).toBe("Failure");
  });

  test("refuses a token signed with a key that isn't GitHub's", async () => {
    expect((await verify(await signWithOtherKey()))._tag).toBe("Failure");
  });

  test("refuses text that is no token, naming no token in the reason", async () => {
    const result = await verify("not-a-jwt");
    expect(result._tag).toBe("Failure");
    expect(JSON.stringify(result)).not.toContain("not-a-jwt");
  });

  test("the reason names the failed check and never the token", async () => {
    const token = await sign(withClaims({ repository: "jive-sh/other", workflow_ref: "jive-sh/other/.github/workflows/pipeline.yml@refs/heads/main" }));
    const result = await verify(token);
    expect(JSON.stringify(result)).toContain("another repository");
    expect(JSON.stringify(result)).not.toContain(token);
  });
});

describe("two audience tokens identify the same deploy job", () => {
  async function verifyPair(change: Claims = {}) {
    const jiveToken = await sign((usual) => ({ ...usual, audience: "https://api.jive.sh" }));
    const { payload } = await jwtVerify(jiveToken, keys, { issuer: GITHUB_ACTIONS_ISSUER, audience: "https://api.jive.sh" });
    const idToken = await sign(withClaims(change));
    return Effect.runPromise(
      Effect.result(
        verifyNpmPublishJob({
          verifiedJiveIdentity: { ...payload, issuer: GITHUB_ACTIONS_ISSUER },
          idToken,
          maybeKeys: Option.some(keys),
        }),
      ),
    );
  }

  test("returns publisher context and immutable IDs from the authenticated Jive identity", async () => {
    expect(await verifyPair()).toMatchObject({
      _tag: "Success",
      success: {
        repositoryId: "101",
        repositoryOwnerId: "42",
        repository: expected.repository,
        workflowFile: "pipeline.yml",
        environment: "latest",
      },
    });
  });

  test.each([
    { name: "a different repository ID with the same name", change: { repository_id: "102" } },
    { name: "a different owner ID with the same name", change: { repository_owner_id: "43" } },
    { name: "a different job in the same run", change: { check_run_id: "202" } },
    { name: "a different run", change: { run_id: "302" } },
    { name: "a different attempt", change: { run_attempt: "2" } },
    { name: "a different eligible event", change: { event_name: "workflow_dispatch" } },
    { name: "a different environment", change: { environment: "preview" } },
  ])("refuses $name even with a valid signature", async ({ change }) => {
    expect((await verifyPair(change))._tag).toBe("Failure");
  });
});

describe("exchanging the ID token at the registry", () => {
  const seen: Array<{ readonly path: string; readonly maybeBearer: Option.Option<string>; readonly body: string }> = [];
  /** Per package, whether a publisher trusts the job; a package not listed is unknown. */
  const publishers = new Map<string, boolean>();
  let mode: "normal" | "garbled" | "down" = "normal";
  const serve = () =>
    Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      fetch: async (request) => {
        const path = new URL(request.url).pathname;
        const maybeName = Option.map(between(path, "/-/npm/v1/oidc/token/exchange/package/", ""), decodeURIComponent);
        if (Option.isNone(maybeName) || request.method !== "POST") return new Response("Not found", { status: 404 });
        seen.push({ path, maybeBearer: bearerOf(request), body: await request.text() });
        if (mode === "down") return new Response("gateway timeout", { status: 503 });
        const maybeTrusted = Option.fromUndefinedOr(publishers.get(maybeName.value));
        if (Option.isNone(maybeTrusted)) return json({ message: "OIDC token exchange error - package not found" }, 404);
        if (!maybeTrusted.value) return json({ message: "OIDC token exchange error - unauthorized" }, 401);
        if (mode === "garbled") return json({ token: PRIVATE_TOKEN, unexpected: true }, 201);
        return json({ token_type: "oidc", token: PRIVATE_TOKEN, created: "2026-11-30T10:30:00.000Z", expires: "2026-11-30T11:30:00.000Z" }, 201);
      },
    });
  let server: ReturnType<typeof serve>;
  beforeAll(() => {
    server = serve();
  });
  afterAll(() => server.stop(true));

  const exchange = (packageName: string) =>
    Effect.runPromise(
      pipe(
        Effect.gen(function* () {
          return yield* (yield* NpmRegistry).exchangeIdToken({ packageName, idToken: "the-job-id-token" });
        }),
        Effect.provide(npmRegistryLayer(server.url.origin)),
        Effect.result,
      ),
    );

  test("a trusted job gets a token for that package, from npm's exchange path, carrying only its ID token", async () => {
    mode = "normal";
    publishers.set("@jive-sh/example", true);
    const result = await exchange("@jive-sh/example");
    expect(result).toMatchObject({
      _tag: "Success",
      success: { status: "exchanged", token: PRIVATE_TOKEN, expiresAt: Date.parse("2026-11-30T11:30:00.000Z") },
    });
    expect(Arr.last(seen)).toEqual(
      Option.some({ path: "/-/npm/v1/oidc/token/exchange/package/@jive-sh%2fexample", maybeBearer: Option.some("the-job-id-token"), body: "" }),
    );
  });

  test("a job no publisher trusts, or a package npm doesn't have, can't be exchanged, and that is not a failure", async () => {
    mode = "normal";
    publishers.set("untrusting", false);
    expect(await exchange("untrusting")).toMatchObject({ _tag: "Success", success: { status: "noPublisher" } });
    expect(await exchange("never-published")).toMatchObject({ _tag: "Success", success: { status: "noPublisher" } });
  });

  test("npm being down is a failure, never 'no publisher', so nothing falls back to the organization's token", async () => {
    mode = "down";
    expect((await exchange("@jive-sh/example"))._tag).toBe("Failure");
  });

  test("an answer npm's docs don't describe fails without repeating the token it carried", async () => {
    mode = "garbled";
    const result = await exchange("@jive-sh/example");
    expect(result._tag).toBe("Failure");
    expect(JSON.stringify(result)).not.toContain(PRIVATE_TOKEN);
    mode = "normal";
  });

  test("no failure message carries the ID token", async () => {
    mode = "down";
    const result = await exchange("@jive-sh/example");
    expect(JSON.stringify(result)).not.toContain("the-job-id-token");
    mode = "normal";
  });
});
