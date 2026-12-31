import { afterAll, beforeAll, beforeEach, describe, expect, test } from "bun:test";
import { convexTest, type TestConvex } from "convex-test";
import { makeFunctionReference } from "convex/server";
import { Option, Schema } from "effect";
import { exportJWK, generateKeyPair, SignJWT } from "jose";
import { npmBlob, type NpmBlob } from "../src/blob";
import { npmIdentity } from "../src/client/index";
import * as connection from "../src/component/connection";
import * as deviceSignIn from "../src/component/deviceSignIn";
import { EVERY_RESOURCE_TYPE, NPM_SESSION_MINUTES } from "../src/component/npm/credential";
import * as organizations from "../src/component/organizations";
import * as packages from "../src/component/packages";
import * as passkeyReference from "../src/component/passkeyReference";
import * as resource from "../src/component/resource";
import schema from "../src/component/schema";
import { NPM_RP_ID } from "../src/npmSecurityKey";
import { connectionKey, NO_END, withEnvironment } from "./environment";
import { at, bearerOf, between, bodyOf, empty, headerOf, json, segmentsOf } from "./json";
import { Approvals, makePasskey, withNpmSite } from "./passkey";

/**
 * The component's functions on an in-memory Convex, behind `defineConnector`'s own grant check, against a fake of npm's
 * registry and of GitHub's keys served by this process. Nothing here reaches npm or GitHub.
 */

const modules = {
  "/convex/_generated/api.js": async () => ({}),
  "/convex/connection.ts": async () => connection,
  "/convex/deviceSignIn.ts": async () => deviceSignIn,
  "/convex/organizations.ts": async () => organizations,
  "/convex/packages.ts": async () => packages,
  "/convex/passkeyReference.ts": async () => passkeyReference,
  "/convex/resource.ts": async () => resource,
};

test("declares npm's browser approval without credential inputs", () => {
  expect(npmIdentity).toEqual({
    system: "npm",
    name: "npm",
    connectHosts: ["app"],
    signIn: {
      _tag: "Offered",
      canonicalType: "account",
      label: "Account (device sign-in)",
      description: "Sign in with your npm account in the browser.",
      declaration: {
        signInHost: "npmjs.com",
        deviceCodeHasUserCode: false,
        inputs: [],
        steps: [{ kind: "device-code" }, { kind: "done" }],
      },
    },
    reach: "account",
    passkeySites: ["www.npmjs.com"],
  });
});

test("declares the app connect host to match its device-code sign-in", () => {
  expect(npmIdentity.connectHosts).toContain("app");
  expect(npmIdentity.signIn._tag).toBe("Offered");
  expect(npmIdentity.signIn.declaration.steps[0].kind).toBe("device-code");
});

const ORGANIZATION_TOKEN = "organization-npm-token";
const OTHER_ACCOUNT_TOKEN = "other-account-npm-token";
/** The session npm's browser login gives once its person approves. */
const BROWSER_SESSION_TOKEN = "browser-login-session-token";
const USERNAMES = new Map([
  [ORGANIZATION_TOKEN, "acme-bot"],
  [OTHER_ACCOUNT_TOKEN, "other-bot"],
  [BROWSER_SESSION_TOKEN, "acme-bot"],
]);
const ORGANIZATIONS = { provider: "package-registry", resourceType: "organization" };
const PACKAGES = { provider: "package-registry", resourceType: "package" };
const OTHER_ORGANIZATION = "another-organization";
const ORGANIZATION = "acme-organization";
const SECURITY_KEY_PAGE = "https://www.npmjs.com/auth/cli/1";
/** npm's page for unpublishing, whose done address is on this registry, so the connector remembers it between calls. */
const UNPUBLISH_PAGE = "https://www.npmjs.com/auth/cli/unpublish-1";
const UNPUBLISH_APPROVAL = "unpublish-1";
const ONE_TIME_RESULT = "npm-one-time-result-7f3a";
/** A revision in npm's form: registry.npmjs.org's for jive-connector-npm, read 2026-12-10. */
const REVISION = "2-860ea9e19010f6241591a9074565e38b";

/**
 * npm's refusals of an unpublish its policy doesn't allow: the `error` of its E405 answer, which npm's CLI prints after
 * the request line. The dependents refusal is from npm/cli issue 1686 (2020). The downloads refusal is from npm/feedback
 * discussion 785 (2023), and names dependents too. The owners criterion is the one doubleloop-io/oxlint-plugin-effect
 * issue 9 quotes (2026), between the 2023 refusal's other lines. Each was recorded unpublishing one version; that npm
 * refuses a whole package's DELETE in the same words is assumed, not recorded.
 */
const refusalNaming = (criteria: string, deprecate: string) =>
  [
    "You can no longer unpublish this package.",
    criteria,
    "",
    "Please deprecate it instead:",
    `npm deprecate -f '${deprecate}' "this package has been deprecated"`,
    "To learn more about our unpublish policies, see https://www.npmjs.com/policies/unpublish",
  ].join("\n");
const DEPENDENTS_REFUSAL = refusalNaming("Failed criteria: \nhas dependent packages in the registry", "my-lib@1.4.0");
const DOWNLOADS_REFUSAL = refusalNaming("Failed criteria:\nhas dependent packages in the registry, has too many downloads", "ccxt@1.40.26");
const OWNERS_REFUSAL = refusalNaming("Failed criteria:\nhas more than 1 maintainer", "@doubleloop-io/oxlint-plugin-effect@0.1.0-rc.0");

/** What `npm trust github` sends for each publisher. */
const Publisher = Schema.Struct({
  type: Schema.String,
  claims: Schema.Struct({ repository: Schema.String, workflow_ref: Schema.Struct({ file: Schema.String }), environment: Schema.String }),
});
interface FakePackage {
  readonly maintainers: ReadonlyArray<string>;
  readonly trust: Array<typeof Publisher.Type & { readonly id: string }>;
  readonly versions: ReadonlyArray<string>;
  readonly access: "public" | "private";
  /** When the package was unpublished: npm then keeps only a stub of its document. */
  readonly maybeUnpublishedAt: Option.Option<string>;
}
/** A package these accounts maintain, with no publisher and no version. */
const maintainedBy = (...maintainers: ReadonlyArray<string>): FakePackage => ({
  maintainers,
  trust: [],
  versions: [],
  access: "public",
  maybeUnpublishedAt: Option.none(),
});
/** The publisher of acme/site's pipeline.yml in `latest`. */
const SITE_PUBLISHER = { id: "trust-1", type: "github", claims: { repository: "acme/site", workflow_ref: { file: "pipeline.yml" }, environment: "latest" } };
/** Keeps the publishers a request adds, each under the next id. */
const addPublishers = (found: FakePackage, body: string): Response => {
  const sent = bodyOf(Schema.Array(Publisher), body);
  for (const { type, claims } of sent) found.trust.push({ id: `trust-${found.trust.length + 1}`, type, claims });
  return json(sent);
};

type SecondFactor = { readonly kind: "none" } | { readonly kind: "waiting" } | { readonly kind: "approved"; readonly otp: string };
const usualNpm = () => ({
  packages: new Map<string, FakePackage>(),
  requests: new Array<string>(),
  /** Each request that carried a one-time result, with the result it carried. */
  oneTimePasswords: new Array<string>(),
  endedTokens: new Array<string>(),
  /** npm answers every write with its security-key page. */
  guarded: false,
  /** Runs while npm handles the registration of a publisher. */
  onAddPublisher: async () => {},
  /** Whether unpublishing asks for npm's security key, and the one-time result npm gives once its page is approved. */
  unpublishSecondFactor: secondFactor({ kind: "none" }),
  /** npm's refusal of unpublishing each package, by name; a package with none is unpublished. */
  unpublishRefusals: new Map<string, string>(),
});
const secondFactor = (one: SecondFactor): SecondFactor => one;
let npm = usualNpm();
const packageNamed = (name: string): Option.Option<FakePackage> => Option.fromUndefinedOr(npm.packages.get(name));
const trustOf = (name: string): Option.Option<FakePackage["trust"]> => Option.map(packageNamed(name), ({ trust }) => trust);

let server: ReturnType<typeof serve>;
let jwk: Readonly<Record<string, unknown>>;
let signingKey: CryptoKey;
let forgingKey: CryptoKey;
let t: TestConvex<typeof schema>;

const guarded = () => json({ authUrl: SECURITY_KEY_PAGE, doneUrl: "https://registry.npmjs.org/-/v1/done?authId=1" }, 401);
const no = (status: number) => new Response("no", { status });

/** The package's document, as npm answers a full read and a read of its primary (`?write=true`) alike. */
const documentOf = (name: string, found: FakePackage) =>
  json(
    Option.match(found.maybeUnpublishedAt, {
      // npm's stub of a package unpublished before (tinyphp-bootstrap, read 2026-12-10): no versions and no maintainers.
      onSome: (time) => ({
        _id: name,
        name,
        _rev: REVISION,
        time: { created: "2026-11-01T00:00:00.000Z", modified: time, unpublished: { time, versions: found.versions } },
      }),
      onNone: () => ({
        _id: name,
        _rev: REVISION,
        name,
        maintainers: found.maintainers.map((one) => ({ name: one })),
        versions: Object.fromEntries(found.versions.map((version) => [version, { name, version }])),
      }),
    }),
  );

/** npm's answer to libnpmpublish's DELETE of a package's revision. npm's CLI ignores the body of a success, so none is sent. */
function unpublish(input: { readonly name: string; readonly revision: string; readonly isKnown: boolean; readonly maybeOtp: Option.Option<string> }): Response {
  const maybeFound = Option.filter(packageNamed(input.name), ({ maybeUnpublishedAt }) => Option.isNone(maybeUnpublishedAt));
  if (Option.isNone(maybeFound)) return no(404);
  if (!input.isKnown) return no(401);
  const asked = npm.unpublishSecondFactor;
  if (asked.kind !== "none" && !(asked.kind === "approved" && Option.contains(input.maybeOtp, asked.otp))) {
    return json({ authUrl: UNPUBLISH_PAGE, doneUrl: `${server.url.origin}/-/v1/done?authId=${UNPUBLISH_APPROVAL}` }, 401);
  }
  if (input.revision !== REVISION) return no(409);
  const maybeRefusal = Option.fromUndefinedOr(npm.unpublishRefusals.get(input.name));
  if (Option.isSome(maybeRefusal)) return json({ error: maybeRefusal.value }, 405);
  npm.packages.set(input.name, { ...maybeFound.value, maybeUnpublishedAt: Option.some(new Date().toISOString()) });
  return empty(200);
}

const IdTokenClaims = Schema.Struct({ repository: Schema.String, environment: Schema.String });
/** Whether a publisher of the package trusts the job whose ID token this is. npm checks its signature first; the connector did already. */
function isTrusted(name: string, idToken: string): boolean {
  const claims = bodyOf(IdTokenClaims, Buffer.from(at(idToken.split("."), 1), "base64url").toString());
  return Option.exists(trustOf(name), (trust) =>
    trust.some((one) => one.claims.repository === claims.repository && one.claims.environment === claims.environment),
  );
}

async function answer(request: Request): Promise<Response> {
  const { pathname, search, searchParams, origin } = new URL(request.url);
  if (pathname === "/github-keys") return json({ keys: [jwk] });
  const line = `${request.method} ${pathname}${search}`;
  npm.requests.push(line);
  const body = await request.text();
  const maybeOtp = headerOf(request, "npm-otp");
  if (Option.isSome(maybeOtp)) npm.oneTimePasswords.push(`${line} ${maybeOtp.value}`);
  const maybeBearer = bearerOf(request);
  const maybeUsername = Option.flatMap(maybeBearer, (token) => Option.fromUndefinedOr(USERNAMES.get(token)));
  if (pathname === "/-/whoami") return Option.match(maybeUsername, { onNone: () => no(401), onSome: (username) => json({ username }) });
  if (pathname === "/-/v1/login" && request.method === "POST") {
    return json({ loginUrl: "https://www.npmjs.com/login?next=/login/cli/1", doneUrl: `${origin}/-/v1/done?sessionId=1` });
  }
  if (pathname === "/-/v1/done" && searchParams.has("authId", UNPUBLISH_APPROVAL)) {
    // As npm-profile's webAuthCheckLogin reads it: 202 while the page waits, then 200 with the one-time result.
    return npm.unpublishSecondFactor.kind === "approved" ? json({ token: npm.unpublishSecondFactor.otp }) : empty(202);
  }
  if (pathname === "/-/v1/done") return json({ token: BROWSER_SESSION_TOKEN });
  const maybeEnded = Option.orElse(between(pathname, "/-/npm/v1/tokens/token/", ""), () => between(pathname, "/-/user/token/", ""));
  if (Option.isSome(maybeEnded) && request.method === "DELETE") {
    npm.endedTokens.push(decodeURIComponent(maybeEnded.value));
    return empty(204);
  }
  if (pathname === "/-/org/acme/package") return json(Object.fromEntries([...npm.packages.keys()].map((name) => [name, "read-write"])));
  const maybeExchanged = Option.map(between(pathname, "/-/npm/v1/oidc/token/exchange/package/", ""), decodeURIComponent);
  if (Option.isSome(maybeExchanged)) {
    const name = maybeExchanged.value;
    return Option.exists(maybeBearer, (idToken) => isTrusted(name, idToken))
      ? json({ token_type: "oidc", token: `publishes-only:${name}`, expires: new Date(Date.now() + 3_600_000).toISOString() }, 201)
      : no(404);
  }
  // A path's segments are a package's name as npm reads it: case-sensitive.
  const segments = segmentsOf(pathname);
  if (pathname.startsWith("/-/package/") && at(segments, 3) === "visibility") {
    const access = Option.match(packageNamed(at(segments, 2)), { onNone: () => "public", onSome: (found) => found.access });
    return json({ [at(segments, 2)]: access });
  }
  if (pathname.startsWith("/-/package/") && at(segments, 3) === "access" && request.method === "POST") {
    const maybeFound = packageNamed(at(segments, 2));
    if (Option.isNone(maybeFound)) return no(404);
    if (npm.guarded) return guarded();
    const { access } = bodyOf(Schema.Struct({ access: Schema.Literals(["public", "private"]) }), body);
    npm.packages.set(at(segments, 2), { ...maybeFound.value, access });
    return json({ ok: true });
  }
  if (pathname.startsWith("/-/package/") && at(segments, 3) === "trust") {
    const maybeFound = packageNamed(at(segments, 2));
    if (Option.isNone(maybeFound)) return no(404);
    if (request.method === "GET") return json(maybeFound.value.trust);
    if (npm.guarded) return guarded();
    await npm.onAddPublisher();
    return addPublishers(maybeFound.value, body);
  }
  const name = at(segments, 0);
  if (segments.length === 3 && at(segments, 1) === "-rev" && request.method === "DELETE") {
    return unpublish({ name, revision: at(segments, 2), isKnown: Option.isSome(maybeUsername), maybeOtp });
  }
  if (request.method === "PUT") {
    const maybeOnly = Option.flatMap(maybeBearer, (token) => between(token, "publishes-only:", ""));
    if (Option.isSome(maybeOnly)) return maybeOnly.value === name ? json({ ok: true }) : new Response("token does not allow this package", { status: 403 });
    if (npm.guarded) return guarded();
    npm.packages.set(name, { ...maintainedBy(...Option.toArray(maybeUsername)), versions: ["0.0.0"] });
    return json({ ok: true });
  }
  return Option.match(packageNamed(name), { onNone: () => no(404), onSome: (found) => documentOf(name, found) });
}
const serve = () => Bun.serve({ hostname: "127.0.0.1", port: 0, fetch: answer });

beforeAll(async () => {
  const github = await generateKeyPair("RS256", { extractable: true });
  const forger = await generateKeyPair("RS256", { extractable: true });
  signingKey = github.privateKey;
  forgingKey = forger.privateKey;
  jwk = { ...(await exportJWK(github.publicKey)), kid: "key-1", alg: "RS256", use: "sig" };
  server = serve();
  process.env["CONNECTION_KEY"] = connectionKey(7);
  process.env["NPM_REGISTRY_URL"] = server.url.origin;
  process.env["GITHUB_ACTIONS_JWKS_URL"] = `${server.url.origin}/github-keys`;
});

afterAll(async () => {
  for (const name of ["CONNECTION_KEY", "NPM_REGISTRY_URL", "GITHUB_ACTIONS_JWKS_URL"]) delete process.env[name];
  await server.stop(true);
});

beforeEach(() => {
  npm = usualNpm();
  t = convexTest(schema, modules);
});

type Args = Readonly<Record<string, unknown>>;
const run = async (name: string, args: Args): Promise<unknown> => t.action(makeFunctionReference<"action">(name), args);
const write = async (name: string, args: Args): Promise<unknown> => t.mutation(makeFunctionReference<"mutation">(name), args);
const read = async (name: string, args: Args): Promise<unknown> => t.query(makeFunctionReference<"query">(name), args);
/** Reads what a test needs from an answer, which fails when the answer is another. */
const connected = Schema.decodeUnknownSync(Schema.Struct({ status: Schema.Literal("connected"), connection: Schema.String }));
const named = Schema.decodeUnknownSync(Schema.Array(Schema.Struct({ packageName: Schema.String })));
const allow = (id: string, holder: string, grants: ReadonlyArray<Args>) =>
  write("connection:allow", { connection: id, organization: ORGANIZATION, holder, grants });
/** The organization's accounts, as they are listed. */
const Accounts = Schema.Array(Schema.Struct({ status: Schema.Unknown, resources: Schema.Unknown }));
const accounts = async () => Schema.decodeUnknownSync(Accounts)(await read("connection:forOrganization", { organization: ORGANIZATION }));

interface Repository {
  readonly id: string;
  readonly owner: string;
  readonly name: string;
}
const DEPLOY_SETUP_HOLDER = "organization:deploy-setup:550e8400-e29b-41d4-a716-446655440000";
const SITE: Repository = { id: "101", owner: "acme", name: "site" };
const DOCS: Repository = { id: "102", owner: "acme", name: "docs" };

const callerOf = (repository: Repository, organization = ORGANIZATION) => ({ holder: `repository:${repository.id}`, organization });
const repositoryRefOf = (repository: Repository): Args => ({
  provider: "git-host",
  resourceType: "repository",
  id: `${repository.owner}/${repository.name}`,
  system: "github",
  parts: { organization: repository.owner, name: repository.name },
  immutableId: repository.id,
});
const everyPackage = (permission: string) => ({ resourceType: "package", instance: "*", permission });
const publishersOf = (repository: Repository) => [
  { repository: { owner: repository.owner, name: repository.name }, workflowFile: "pipeline.yml", environment: "latest" },
];

/** The usual sign-in: a session from npm's browser login, as the device sign-in hands it to `connection.connect`. Jive may not end this one. */
const SESSION = () => ({
  token: ORGANIZATION_TOKEN,
  endable: false,
  maybeSessionExpiresAt: Option.some(Date.now() + NPM_SESSION_MINUTES * 60 * 1000),
  maybePasskeyId: Option.none<string>(),
});

const connectSession = (blob: NpmBlob) =>
  run("connection:connect", { organization: ORGANIZATION, reach: ["*"], requested: EVERY_RESOURCE_TYPE, blob: npmBlob(blob) });

const connect = async (blob: NpmBlob = SESSION()): Promise<string> => {
  const answer = await connectSession(blob);
  expect(answer).toMatchObject({ status: "connected", account: { id: "acme-bot" } });
  return connected(answer).connection;
};

/** A connection both repositories hold every package permission on, so only the binding separates them. */
const connectForBoth = async (blob: NpmBlob = SESSION()): Promise<string> => {
  const id = await connect(blob);
  await allow(id, DEPLOY_SETUP_HOLDER, [everyPackage("administer")]);
  for (const repository of [SITE, DOCS]) await allow(id, `repository:${repository.id}`, [everyPackage("publish"), everyPackage("administer")]);
  return id;
};

test("single-account installations let the npm account reconnect without changing its connection ID", () =>
  withEnvironment({ REQUIRE_ACCOUNT_ACTIVATION: "true" }, async () => {
    const first = await connect();
    expect(await connectSession({ ...SESSION(), token: OTHER_ACCOUNT_TOKEN })).toMatchObject({ status: "refused" });
    expect(await connect()).toBe(first);
  }));

const provision = (input: { readonly connection: string; readonly repository: Repository; readonly name: string }, organization = ORGANIZATION) =>
  run("packages:setup", {
    connection: input.connection,
    caller: { holder: DEPLOY_SETUP_HOLDER, organization },
    id: input.name,
    repository: repositoryRefOf(input.repository),
  });

interface JobToken {
  readonly key: CryptoKey;
  readonly environment: string;
  readonly workflow: string;
  readonly audience: string;
  readonly expiresIn: number;
}
/** GitHub's ID token for the repository's deploy job, with what `change` makes of the usual one. */
const idToken = (repository: Repository, change: (usual: JobToken) => JobToken = (usual) => usual) => {
  const input = change({ key: signingKey, environment: "latest", workflow: "pipeline.yml", audience: "npm:registry.npmjs.org", expiresIn: 300 });
  return new SignJWT({
    repository: `${repository.owner}/${repository.name}`,
    environment: input.environment,
    workflow_ref: `${repository.owner}/${repository.name}/.github/workflows/${input.workflow}@refs/heads/main`,
    job_workflow_ref: "jive-sh/jive/.github/workflows/reusable-pipeline.yml@refs/heads/main",
    repository_id: repository.id === SITE.id ? "101" : "102",
    repository_owner_id: "42",
    check_run_id: "201",
    run_id: "301",
    run_attempt: "1",
    ref: "refs/heads/main",
    ref_protected: "true",
    event_name: "push",
    runner_environment: "github-hosted",
  })
    .setProtectedHeader({ alg: "RS256", kid: "key-1" })
    .setIssuer("https://token.actions.githubusercontent.com")
    .setAudience(input.audience)
    .setIssuedAt()
    .setExpirationTime(Math.floor(Date.now() / 1000) + input.expiresIn)
    .sign(input.key);
};

interface Issue {
  readonly caller: Repository;
  readonly organization: string;
  readonly permission: string;
  readonly name: string;
  readonly step: string;
  readonly maybeEnvironment: Option.Option<string>;
  readonly maybeIdToken: Option.Option<string>;
}
const encodeJob = Schema.encodeSync(Schema.Struct({ environment: Schema.OptionFromNullOr(Schema.String), idToken: Schema.OptionFromNullOr(Schema.String) }));
/** Asks for the token the repository's deploy job publishes the package with, or for what `change` makes of that. */
const issue = async (connection: string, repository: Repository, name: string, change: (usual: Issue) => Issue = (usual) => usual) => {
  const input = change({
    caller: repository,
    organization: ORGANIZATION,
    permission: "publish",
    name,
    step: "deploy",
    maybeEnvironment: Option.some("latest"),
    maybeIdToken: Option.some(await idToken(repository)),
  });
  return await run("connection:issue", {
    connection,
    caller: callerOf(input.caller, input.organization),
    grant: { resourceType: "package", instance: input.name, permission: input.permission },
    job: { repository, step: input.step, ...encodeJob({ environment: input.maybeEnvironment, idToken: input.maybeIdToken }) },
  });
};

const rows = () => t.run(async (ctx) => await ctx.db.query("packages").withIndex("by_creation_time").take(256));

describe("packages.create", () => {
  test.each([
    { name: "repository:<id>", holder: `repository:${SITE.id}` },
    { name: "person:*", holder: "person:alice" },
    { name: "workflow:*", holder: "workflow:run-1" },
    { name: "organization:acme", holder: "organization:acme" },
    { name: "organization:deploy-setup:<uuid>", holder: DEPLOY_SETUP_HOLDER },
  ])("refuses $name with or without publishers, even when granted publish and administer, before npm is asked", async ({ holder }) => {
    const id = await connect();
    await allow(id, holder, [everyPackage("publish"), everyPackage("administer")]);
    npm.requests = [];
    for (const publishers of [publishersOf(SITE), []]) {
      expect(
        await run("packages:create", {
          connection: id,
          caller: { holder, organization: ORGANIZATION },
          spec: { name: "@acme/site", access: "public", publishers },
        }),
      ).toEqual({ status: "refused", reason: "npm packages and trusted publishers are configured only through packages.setup" });
    }
    expect(npm.requests).toEqual([]);
    expect(await rows()).toEqual([]);
    expect(await t.run(async (ctx) => await ctx.db.query("provisioningClaims").withIndex("by_creation_time").take(256))).toEqual([]);
  });

  test("still enforces the publish grant and pinned immutableId grant checks before npm is asked", async () => {
    const id = await connect();
    npm.requests = [];
    expect(
      await run("packages:create", {
        connection: id,
        caller: callerOf(SITE),
        spec: { name: "@acme/site", access: "public", publishers: publishersOf(SITE) },
      }),
    ).toMatchObject({ status: "refused", reason: expect.stringContaining(`has no grant of "publish" on the package "@acme/site"`) });
    await allow(id, `repository:${SITE.id}`, [{ resourceType: "package", instance: "@acme/site", permission: "publish", immutableId: "former-package" }]);
    expect(
      await run("packages:create", {
        connection: id,
        caller: callerOf(SITE),
        spec: { name: "@acme/site", access: "public", publishers: publishersOf(SITE) },
      }),
    ).toEqual({ status: "refused", reason: "npm exposes no immutable resource id to compare with this grant" });
    expect(npm.requests).toEqual([]);
  });
});

describe("packages.update", () => {
  test.each([
    { name: "the bound repository:<id>", holder: `repository:${SITE.id}` },
    { name: "another repository:<id>", holder: `repository:${DOCS.id}` },
    { name: "person:*", holder: "person:alice" },
    { name: "workflow:*", holder: "workflow:run-1" },
    { name: "organization:deploy-setup:<uuid>", holder: DEPLOY_SETUP_HOLDER },
  ])("refuses caller-supplied publishers from $name even when granted publish and administer, without changing access or asking npm", async ({ holder }) => {
    const id = await connectForBoth();
    await provision({ connection: id, repository: SITE, name: "@acme/site" });
    await allow(id, holder, [everyPackage("publish"), everyPackage("administer")]);
    npm.requests = [];
    for (const changes of [{ publishers: publishersOf(DOCS) }, { publishers: [] }, { access: "restricted", publishers: publishersOf(SITE) }]) {
      expect(
        await run("packages:update", {
          connection: id,
          caller: { holder, organization: ORGANIZATION },
          id: "@acme/site",
          changes,
        }),
      ).toEqual({ status: "refused", reason: "trusted publishers are configured only through packages.setup" });
    }
    expect(npm.requests).toEqual([]);
    expect(Option.map(packageNamed("@acme/site"), ({ access }) => access)).toEqual(Option.some("public"));
    expect(trustOf("@acme/site")).toEqual(Option.some([SITE_PUBLISHER]));
  });

  test("allows non-publisher updates (access change and readback) for the bound repository", async () => {
    const id = await connectForBoth();
    await provision({ connection: id, repository: SITE, name: "@acme/site" });
    npm.requests = [];
    expect(
      await run("packages:update", {
        connection: id,
        caller: callerOf(SITE),
        id: "@acme/site",
        changes: { access: "restricted" },
      }),
    ).toEqual({
      status: "ready",
      resource: {
        id: "@acme/site",
        name: "@acme/site",
        access: "restricted",
        publishers: [{ repository: { owner: "acme", name: "site" }, workflowFile: "pipeline.yml", environment: "latest", status: "unvalidated" }],
      },
    });
    expect(Option.map(packageNamed("@acme/site"), ({ access }) => access)).toEqual(Option.some("private"));

    npm.requests = [];
    expect(
      await run("packages:update", {
        connection: id,
        caller: callerOf(SITE),
        id: "@acme/site",
        changes: {},
      }),
    ).toMatchObject({ status: "ready", resource: { id: "@acme/site", access: "restricted" } });
    expect(npm.requests.filter((request) => !request.startsWith("GET"))).toEqual([]);

    npm.guarded = true;
    expect(
      await run("packages:update", {
        connection: id,
        caller: callerOf(SITE),
        id: "@acme/site",
        changes: { access: "public" },
      }),
    ).toMatchObject({ status: "passkeyApproval", url: SECURITY_KEY_PAGE, rpId: "www.npmjs.com" });
  });

  test("returns missing for non-repository callers when publishers are omitted and refuses another repository", async () => {
    const id = await connectForBoth();
    await provision({ connection: id, repository: SITE, name: "@acme/site" });
    await allow(id, "person:alice", [everyPackage("administer")]);
    npm.requests = [];
    expect(
      await run("packages:update", {
        connection: id,
        caller: { holder: "person:alice", organization: ORGANIZATION },
        id: "@acme/site",
        changes: { access: "restricted" },
      }),
    ).toEqual({ status: "missing" });
    expect(
      await run("packages:update", {
        connection: id,
        caller: callerOf(DOCS),
        id: "@acme/site",
        changes: { access: "restricted" },
      }),
    ).toEqual({ status: "refused", reason: "@acme/site is provisioned for another code repository" });
    expect(npm.requests).toEqual([]);
  });
});

describe("provisioning", () => {
  test("leaves an active provisioning claim alone without asking npm", async () => {
    const id = await connectForBoth();
    await t.run(async (ctx) => {
      await ctx.db.insert("provisioningClaims", { packageName: "@acme/site", holder: "other-job", expiresAt: Date.now() + 60_000 });
    });
    npm.requests = [];
    expect(await provision({ connection: id, repository: SITE, name: "@acme/site" })).toMatchObject({ status: "inProgress", retryAfterSeconds: 10 });
    expect(npm.requests).toEqual([]);
    expect(await rows()).toEqual([]);
    expect(await t.run(async (ctx) => await ctx.db.query("provisioningClaims").withIndex("by_creation_time").take(256))).toMatchObject([
      { holder: "other-job" },
    ]);
  });

  test("creates the package, registers the publisher and binds the package to its repository", async () => {
    const id = await connectForBoth();
    expect(await provision({ connection: id, repository: SITE, name: "@acme/site" })).toMatchObject({
      status: "ready",
      resource: { id: "@acme/site", publishers: [{ status: "unvalidated" }] },
    });
    expect(trustOf("@acme/site")).toEqual(Option.some([SITE_PUBLISHER]));
    expect(await rows()).toMatchObject([{ packageName: "@acme/site", codeRepositoryId: SITE.id, trustedPublishers: [{ environment: "latest" }] }]);
  });

  test("again changes nothing at npm", async () => {
    const id = await connectForBoth();
    await provision({ connection: id, repository: SITE, name: "@acme/site" });
    npm.requests = [];
    expect(await provision({ connection: id, repository: SITE, name: "@acme/site" })).toMatchObject({ status: "ready" });
    expect(npm.requests.filter((request) => !request.startsWith("GET"))).toEqual([]);
  });

  test("keeps a row the connector before it stored, whose publisher is still fresh", async () => {
    const id = await connectForBoth();
    const registeredAt = Date.now() - 60_000;
    npm.packages.set("@acme/site", { ...maintainedBy("acme-bot"), trust: [SITE_PUBLISHER] });
    await t.run(async (ctx) => {
      await ctx.db.insert("packages", {
        packageName: "@acme/site",
        codeRepositoryId: SITE.id,
        trustedPublishers: [{ environment: "latest", registeredAt }],
        lastProvisionedAt: registeredAt,
      });
    });
    expect(await provision({ connection: id, repository: SITE, name: "@acme/site" })).toMatchObject({ status: "ready" });
    expect(await rows()).toMatchObject([{ codeRepositoryId: SITE.id, trustedPublishers: [{ environment: "latest", registeredAt }] }]);
  });

  test("answers npm's page when npm wants its security key, binding nothing, and lets the next caller in", async () => {
    const id = await connectForBoth();
    npm.guarded = true;
    expect(await provision({ connection: id, repository: SITE, name: "@acme/site" })).toMatchObject({
      status: "passkeyApproval",
      url: SECURITY_KEY_PAGE,
      rpId: "www.npmjs.com",
    });
    expect(await rows()).toEqual([]);
    npm.guarded = false;
    expect(await provision({ connection: id, repository: SITE, name: "@acme/site" })).toMatchObject({ status: "ready" });
  });

  test("a guarded write names the passkey reference carried on the connection", async () => {
    const id = await connectForBoth({ ...SESSION(), maybePasskeyId: Option.some("org-passkey-1") });
    npm.guarded = true;
    expect(await provision({ connection: id, repository: SITE, name: "@acme/site" })).toMatchObject({
      status: "passkeyApproval",
      url: SECURITY_KEY_PAGE,
      rpId: "www.npmjs.com",
      passkeyId: "org-passkey-1",
    });
  });

  test("a noted passkey reference is used when the connection blob has none", async () => {
    const id = await connectForBoth();
    expect(await write("passkeyReference:note", { organization: ORGANIZATION, passkeyId: "noted-passkey" })).toBeNull();
    npm.guarded = true;
    expect(await provision({ connection: id, repository: SITE, name: "@acme/site" })).toMatchObject({
      status: "passkeyApproval",
      rpId: "www.npmjs.com",
      passkeyId: "noted-passkey",
    });
  });

  test("automates npm 2FA on placeholder publish and trusted publisher registration through the organization's signer, which completes the account's setup", async () => {
    const passkey = await makePasskey("org-passkey-auto-1");
    const approvals = new Approvals(passkey);
    let maybePackage = Option.none<FakePackage>();
    const otpSeen: Array<string> = [];
    const autoServer = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      async fetch(request) {
        const url = new URL(request.url);
        const body = await request.text();
        const maybeOtp = headerOf(request, "npm-otp");
        if (Option.isSome(maybeOtp)) otpSeen.push(`${request.method} ${url.pathname} ${maybeOtp.value}`);
        if (url.pathname === "/-/whoami") return json({ username: "acme-bot" });
        const maybeApproval = await approvals.answer(request.method, url, body);
        if (Option.isSome(maybeApproval)) return maybeApproval.value;
        const isTrust = url.pathname === "/-/package/@acme%2fauto/trust";
        if (!isTrust && url.pathname !== "/@acme%2fauto") return no(404);
        if (request.method === "GET") {
          return Option.match(maybePackage, { onNone: () => no(404), onSome: (found) => (isTrust ? json(found.trust) : documentOf("@acme/auto", found)) });
        }
        if (!approvals.admits(maybeOtp)) return approvals.challenge(url.origin);
        if (isTrust) return Option.match(maybePackage, { onNone: () => no(404), onSome: (found) => addPublishers(found, body) });
        maybePackage = Option.some({ ...maintainedBy("acme-bot"), versions: ["0.0.0"] });
        return json({ ok: true });
      },
    });
    try {
      await withNpmSite(autoServer.url.origin, () =>
        withEnvironment({ NPM_REGISTRY_URL: autoServer.url.origin }, async () => {
          t = convexTest(schema, { ...modules, "/convex/keys.ts": async () => passkey.functions });
          const id = await connect();
          await allow(id, DEPLOY_SETUP_HOLDER, [everyPackage("administer")]);
          await write("connection:configurePasskeySigner", { organization: ORGANIZATION, signer: await run("keys:handle", {}), key: "npm-connector-key" });
          expect((await accounts()).map(({ status }) => status)).toEqual([{ _tag: "SetupIncomplete", missing: ["passkey"] }]);
          expect(await provision({ connection: id, repository: SITE, name: "@acme/auto" })).toMatchObject({
            status: "ready",
            resource: { id: "@acme/auto", publishers: [{ status: "unvalidated" }] },
          });
          expect(passkey.asked.map(({ rpId }) => rpId)).toEqual([NPM_RP_ID, NPM_RP_ID]);
          expect(otpSeen).toEqual(["PUT /@acme%2fauto otp-auth-1", "POST /-/package/@acme%2fauto/trust otp-auth-2"]);
          expect(Option.map(maybePackage, ({ trust }) => trust.length)).toEqual(Option.some(1));
          expect((await accounts()).map(({ status }) => status)).toEqual([{ _tag: "Connected" }]);
        }),
      );
    } finally {
      await autoServer.stop(true);
    }
  });

  test("retries past cross-IP 403 and 202 pending approval polls during guarded writes and succeeds once npm confirms", async () => {
    const passkey = await makePasskey("org-passkey-auto-retry");
    const approvals = new Approvals(passkey);
    let maybePackage = Option.none<FakePackage>();
    const pendingByAuth = new Map<string, Array<Response>>();
    let donePolls = 0;
    const autoServer = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      async fetch(request) {
        const url = new URL(request.url);
        const body = await request.text();
        const maybeOtp = headerOf(request, "npm-otp");
        if (url.pathname === "/-/whoami") return json({ username: "acme-bot" });
        if (url.pathname === "/-/v1/done") {
          donePolls += 1;
          const authId = Option.getOrElse(Option.fromNullOr(url.searchParams.get("authId")), () => "");
          const queue = Option.getOrElse(Option.fromUndefinedOr(pendingByAuth.get(authId)), () => {
            const created = [json({ message: "forbidden" }, 403), empty(202)];
            pendingByAuth.set(authId, created);
            return created;
          });
          const maybePending = Option.fromUndefinedOr(queue.shift());
          if (Option.isSome(maybePending)) return maybePending.value;
        }
        const maybeApproval = await approvals.answer(request.method, url, body);
        if (Option.isSome(maybeApproval)) return maybeApproval.value;
        const isTrust = url.pathname === "/-/package/@acme%2fretry/trust";
        if (!isTrust && url.pathname !== "/@acme%2fretry") return no(404);
        if (request.method === "GET") {
          return Option.match(maybePackage, { onNone: () => no(404), onSome: (found) => (isTrust ? json(found.trust) : documentOf("@acme/retry", found)) });
        }
        if (!approvals.admits(maybeOtp)) return approvals.challenge(url.origin);
        if (isTrust) return Option.match(maybePackage, { onNone: () => no(404), onSome: (found) => addPublishers(found, body) });
        maybePackage = Option.some({ ...maintainedBy("acme-bot"), versions: ["0.0.0"] });
        return json({ ok: true });
      },
    });
    try {
      await withNpmSite(autoServer.url.origin, () =>
        withEnvironment({ NPM_REGISTRY_URL: autoServer.url.origin }, async () => {
          t = convexTest(schema, { ...modules, "/convex/keys.ts": async () => passkey.functions });
          const id = await connect();
          await allow(id, DEPLOY_SETUP_HOLDER, [everyPackage("administer")]);
          await write("connection:configurePasskeySigner", { organization: ORGANIZATION, signer: await run("keys:handle", {}), key: "npm-connector-key" });
          expect(await provision({ connection: id, repository: SITE, name: "@acme/retry" })).toMatchObject({
            status: "ready",
            resource: { id: "@acme/retry", publishers: [{ status: "unvalidated" }] },
          });
          // Two guarded writes (placeholder publish + trusted publisher), each seeing 403, 202, then 200.
          expect(donePolls).toBe(6);
          expect((await accounts()).map(({ status }) => status)).toEqual([{ _tag: "Connected" }]);
        }),
      );
    } finally {
      await autoServer.stop(true);
    }
  });

  test("refuses a package the account doesn't maintain", async () => {
    const id = await connectForBoth();
    npm.packages.set("@acme/site", maintainedBy("someone-else"));
    expect(await provision({ connection: id, repository: SITE, name: "@acme/site" })).toMatchObject({
      status: "refused",
      reason: expect.stringContaining("does not maintain it"),
    });
  });
});

describe("a package bound to one repository", () => {
  let id: string;
  beforeEach(async () => {
    id = await connectForBoth();
    await provision({ connection: id, repository: SITE, name: "@acme/site" });
    npm.requests = [];
  });

  test("is refused to another that holds every package permission, before npm is asked", async () => {
    expect(await provision({ connection: id, repository: DOCS, name: "@acme/site" })).toMatchObject({
      status: "refused",
      reason: expect.stringContaining("another code repository"),
    });
    expect(await run("packages:update", { connection: id, caller: callerOf(DOCS), id: "@acme/site", changes: { access: "restricted" } })).toMatchObject({
      status: "refused",
      reason: expect.stringContaining("another code repository"),
    });
    expect(await run("packages:remove", { connection: id, caller: callerOf(DOCS), id: "@acme/site" })).toMatchObject({ status: "refused" });
    expect(await run("packages:get", { connection: id, caller: callerOf(DOCS), id: "@acme/site" })).toEqual({ status: "missing" });
    expect(npm.requests).toEqual([]);
  });

  test.each([
    { name: "@acme/x/../@acme%2fsite" },
    { name: "@acme/../@acme%2fsite" },
    { name: "@acme/site?x" },
    { name: "@acme/site#x" },
    { name: "@acme/site/" },
    { name: "@acme%2fsite" },
    { name: "." },
    { name: ".." },
  ])("can't be reached by another through the name $name", async ({ name }) => {
    expect(await provision({ connection: id, repository: DOCS, name })).toMatchObject({ status: "refused" });
    expect(npm.requests).toEqual([]);
    for (const [call, args] of Object.entries({ get: {}, update: { changes: { access: "restricted" } }, remove: {} })) {
      expect(await run(`packages:${call}`, { connection: id, caller: callerOf(DOCS), id: name, ...args })).toEqual(
        expect.objectContaining({ status: expect.stringMatching(/^(missing|refused)$/) }),
      );
    }
    expect(await issue(id, DOCS, name)).toMatchObject({ status: "refused" });
    expect(npm.requests).toEqual([]);
    expect(trustOf("@acme/site")).toEqual(Option.some([SITE_PUBLISHER]));
    expect(await rows()).toHaveLength(1);
  });

  test("isn't written by a provisioning that outlived its claim and lost the package", async () => {
    npm.packages.set("@acme/new", maintainedBy("acme-bot"));
    npm.onAddPublisher = async () => {
      await t.run(async (ctx) => {
        await ctx.db.insert("packages", { packageName: "@acme/new", codeRepositoryId: DOCS.id, trustedPublishers: [], lastProvisionedAt: 1 });
      });
    };
    expect(await provision({ connection: id, repository: SITE, name: "@acme/new" })).toMatchObject({
      status: "refused",
      reason: expect.stringContaining("another code repository"),
    });
    expect((await rows()).filter((row) => row.packageName === "@acme/new")).toMatchObject([
      { codeRepositoryId: DOCS.id, trustedPublishers: [], lastProvisionedAt: 1 },
    ]);
  });

  test("only the reserving repository can recover an accepted publisher after losing its claim", async () => {
    const name = "@acme/pending";
    npm.packages.set(name, maintainedBy("acme-bot"));
    npm.onAddPublisher = async () => {
      await t.run(async (ctx) => {
        for (const claim of await ctx.db
          .query("provisioningClaims")
          .withIndex("by_package_name", (q) => q.eq("packageName", name))
          .take(256))
          await ctx.db.patch(claim._id, { expiresAt: 0 });
      });
    };
    expect(await provision({ connection: id, repository: SITE, name })).toMatchObject({ status: "inProgress" });
    expect(Option.map(trustOf(name), ({ length }) => length)).toEqual(Option.some(1));
    expect((await rows()).some((row) => row.packageName === name)).toBe(false);
    npm.requests = [];
    expect(await issue(id, SITE, name)).toMatchObject({ status: "unavailable" });
    const ready = await read("resource:packagesOfCodeRepositories", { codeRepositoryIds: [SITE.id] });
    expect(named(ready).map(({ packageName }) => packageName)).not.toContain(name);
    expect(await provision({ connection: id, repository: DOCS, name })).toMatchObject({ status: "refused" });
    const foreign = { connection: id, caller: callerOf(DOCS), id: name };
    expect(await run("packages:get", foreign)).toEqual({ status: "missing" });
    expect(await run("packages:remove", foreign)).toMatchObject({ status: "refused" });
    expect(npm.requests).toEqual([]);
    npm.onAddPublisher = async () => {};
    expect(await provision({ connection: id, repository: SITE, name })).toMatchObject({ status: "ready" });
    expect(npm.requests.every((request) => request.startsWith("GET"))).toBe(true);
    expect((await rows()).filter((row) => row.packageName === name)).toMatchObject([
      { codeRepositoryId: SITE.id, trustedPublishers: [{ environment: "latest" }] },
    ]);
  });

  test("scope listings require an account holder with a grant", async () => {
    await provision({ connection: id, repository: DOCS, name: "@acme/docs" });
    npm.requests = [];
    const list = (holder: string) => run("packages:list", { connection: id, caller: { holder, organization: ORGANIZATION }, parent: { scope: "@acme" } });
    expect(await list(`repository:${SITE.id}`)).toMatchObject({ status: "refused" });
    expect(npm.requests).toEqual([]);
    expect(await list("account:admin")).toMatchObject({ status: "refused" });
    await allow(id, "account:admin", [everyPackage("publish")]);
    const Listed = Schema.Struct({ status: Schema.Literal("listed"), resources: Schema.Array(Schema.Struct({ name: Schema.String })) });
    const { resources } = Schema.decodeUnknownSync(Listed)(await list("account:admin"));
    expect(resources.map(({ name }) => name).sort()).toEqual(["@acme/docs", "@acme/site"]);
  });
});

describe("packages.remove", () => {
  let id: string;
  beforeEach(async () => {
    id = await connectForBoth();
    expect(await provision({ connection: id, repository: SITE, name: "@acme/site" })).toMatchObject({ status: "ready" });
    npm.requests = [];
  });

  const remove = (repository: Repository) => run("packages:remove", { connection: id, caller: callerOf(repository), id: "@acme/site" });
  const unpublished = () => Option.exists(packageNamed("@acme/site"), ({ maybeUnpublishedAt }) => Option.isSome(maybeUnpublishedAt));
  const claims = () => t.run(async (ctx) => await ctx.db.query("provisioningClaims").withIndex("by_creation_time").take(256));
  const READ = "GET /@acme%2fsite?write=true";
  const DELETE = `DELETE /@acme%2fsite/-rev/${REVISION}`;

  test("deletes the revision npm's primary holds, which unpublishes every version, and forgets the package", async () => {
    expect(await remove(SITE)).toEqual({ status: "removed" });
    expect(npm.requests).toEqual([READ, DELETE]);
    expect(npm.oneTimePasswords).toEqual([]);
    expect(unpublished()).toBe(true);
    expect(await rows()).toEqual([]);
    expect(await read("resource:packagesOfCodeRepositories", { codeRepositoryIds: [SITE.id] })).toEqual([]);
    expect(await claims()).toEqual([]);
  });

  test("answers missing for a package npm marks unpublished, deleting nothing, and forgets its binding", async () => {
    npm.packages.set("@acme/site", { ...maintainedBy("acme-bot"), maybeUnpublishedAt: Option.some("2026-11-05T14:02:58.233Z") });
    expect(await remove(SITE)).toEqual({ status: "missing" });
    expect(npm.requests).toEqual([READ]);
    expect(await rows()).toEqual([]);
  });

  test("gives a person npm's security-key page, then sends npm's one-time result once the page is approved", async () => {
    npm.unpublishSecondFactor = { kind: "waiting" };
    const page = {
      status: "personNeeded",
      reason: "npm asks for its security key to unpublish @acme/site; approve it on npm's page, then remove the package again",
      url: UNPUBLISH_PAGE,
    };
    expect(await remove(SITE)).toEqual(page);
    expect(npm.requests).toEqual([READ, DELETE]);
    // While the page waits, a removal only asks npm whether it was approved.
    npm.requests = [];
    expect(await remove(SITE)).toEqual(page);
    expect(npm.requests).toEqual([`GET /-/v1/done?authId=${UNPUBLISH_APPROVAL}`]);
    expect(unpublished()).toBe(false);
    npm.unpublishSecondFactor = { kind: "approved", otp: ONE_TIME_RESULT };
    npm.requests = [];
    expect(await remove(SITE)).toEqual({ status: "removed" });
    expect(npm.requests).toEqual([`GET /-/v1/done?authId=${UNPUBLISH_APPROVAL}`, READ, DELETE]);
    // As npm's CLI retries: both requests carry the one-time result, and no request before the approval did.
    expect(npm.oneTimePasswords).toEqual([`${READ} ${ONE_TIME_RESULT}`, `${DELETE} ${ONE_TIME_RESULT}`]);
    expect(unpublished()).toBe(true);
    expect(await t.run(async (ctx) => await ctx.db.query("passkeyApprovals").withIndex("by_creation_time").take(256))).toEqual([]);
  });

  test.each([
    { name: "dependents", refusal: DEPENDENTS_REFUSAL, reason: "it has dependent packages in the registry" },
    { name: "downloads", refusal: DOWNLOADS_REFUSAL, reason: "it has dependent packages in the registry, has too many downloads" },
    { name: "owners", refusal: OWNERS_REFUSAL, reason: "it has more than 1 maintainer" },
  ])("returns npm's $name refusal naming npm's reason, without asking npm again, and keeps the package", async ({ refusal, reason }) => {
    npm.unpublishRefusals.set("@acme/site", refusal);
    expect(await remove(SITE)).toEqual({
      status: "refused",
      reason: `npm keeps @acme/site under its unpublish policy (https://docs.npmjs.com/policies/unpublish): ${reason}. Nothing changed; remove it again once that no longer holds`,
    });
    expect(npm.requests).toEqual([READ, DELETE]);
    expect(unpublished()).toBe(false);
    expect(await rows()).toMatchObject([{ packageName: "@acme/site", codeRepositoryId: SITE.id }]);
    expect(await claims()).toEqual([]);
    // The caller may try again: once npm's condition no longer holds, the same removal goes through.
    npm.unpublishRefusals.delete("@acme/site");
    expect(await remove(SITE)).toEqual({ status: "removed" });
  });

  test("refuses a caller with no grant to administer the package, before npm is asked", async () => {
    await allow(id, `repository:${SITE.id}`, [everyPackage("publish")]);
    expect(await remove(SITE)).toEqual({ status: "refused", reason: expect.stringContaining(`has no grant of "administer" on the package "@acme/site"`) });
    expect(npm.requests).toEqual([]);
    expect(unpublished()).toBe(false);
  });

  test("refuses a repository the package isn't bound to, though it may administer every package, before npm is asked", async () => {
    expect(await remove(DOCS)).toEqual({ status: "refused", reason: "@acme/site is provisioned for another code repository" });
    expect(npm.requests).toEqual([]);
    expect(unpublished()).toBe(false);
    expect(await rows()).toMatchObject([{ packageName: "@acme/site", codeRepositoryId: SITE.id }]);
  });

  test("refuses while another call holds the package's claim, before npm is asked", async () => {
    await t.run(async (ctx) => {
      await ctx.db.insert("provisioningClaims", { packageName: "@acme/site", holder: "other-job", expiresAt: Date.now() + 60_000 });
    });
    expect(await remove(SITE)).toEqual({ status: "refused", reason: "another call is changing @acme/site; remove it again in 10 seconds" });
    expect(npm.requests).toEqual([]);
    expect(unpublished()).toBe(false);
  });
});

test("a grant on one package doesn't reach another npm keeps under the same letters", async () => {
  const id = await connect();
  await allow(id, DEPLOY_SETUP_HOLDER, [{ resourceType: "package", instance: "jsonstream", permission: "administer" }]);
  npm.packages.set("JSONStream", maintainedBy("acme-bot"));
  expect(await provision({ connection: id, repository: DOCS, name: "JSONStream" })).toMatchObject({ status: "refused" });
  expect(trustOf("JSONStream")).toEqual(Option.some([]));
});

describe("another organization", () => {
  test("is refused holding the same grant, before npm is asked", async () => {
    const id = await connectForBoth();
    await provision({ connection: id, repository: SITE, name: "@acme/site" });
    npm.requests = [];
    expect(await provision({ connection: id, repository: SITE, name: "@acme/site" }, OTHER_ORGANIZATION)).toEqual({
      status: "refused",
      reason: "the connection doesn't exist",
    });
    expect(await issue(id, SITE, "@acme/site", (usual) => ({ ...usual, organization: OTHER_ORGANIZATION }))).toEqual({
      status: "refused",
      reason: "the connection doesn't exist",
    });
    expect(npm.requests).toEqual([]);
  });
});

describe("connection.issue", () => {
  let id: string;
  beforeEach(async () => {
    id = await connectForBoth();
    await provision({ connection: id, repository: SITE, name: "@acme/site" });
    await provision({ connection: id, repository: DOCS, name: "@acme/docs" });
    npm.requests = [];
  });

  test("gives a job the token npm made for its own package, and no other", async () => {
    const Issued = Schema.Struct({ status: Schema.Literal("issued"), variables: Schema.Struct({ NPM_TOKEN: Schema.String }), expiresAt: Schema.Number });
    const answer = Schema.decodeUnknownSync(Issued, { onExcessProperty: "error" })(await issue(id, SITE, "@acme/site"));
    expect(answer.variables.NPM_TOKEN).toBe("publishes-only:@acme/site");
    expect(answer.expiresAt).toBeGreaterThan(Date.now());
    expect(npm.requests).toEqual(["POST /-/npm/v1/oidc/token/exchange/package/@acme%2fsite"]);
    const headers = { authorization: `Bearer ${answer.variables.NPM_TOKEN}` };
    const registry = server.url.origin;
    expect((await fetch(`${registry}/@acme%2fdocs`, { method: "PUT", headers })).status).toBe(403);
    expect((await fetch(`${registry}/@acme%2fsite`, { method: "PUT", headers })).status).toBe(200);
  });

  test("refuses a job another repository's package, whatever it was granted, before npm is asked", async () => {
    expect(await issue(id, SITE, "@acme/docs")).toMatchObject({ status: "refused", reason: expect.stringContaining("another code repository") });
    expect(npm.requests).toEqual([]);
  });

  test("refuses a caller that isn't the job's own repository", async () => {
    expect(await issue(id, SITE, "@acme/site", (usual) => ({ ...usual, caller: DOCS }))).toMatchObject({ status: "refused" });
    expect(npm.requests).toEqual([]);
  });

  test.each([
    { name: "a token GitHub didn't sign", token: () => idToken(SITE, (usual) => ({ ...usual, key: forgingKey })) },
    { name: "another repository's", token: () => idToken(DOCS) },
    { name: "another environment's", token: () => idToken(SITE, (usual) => ({ ...usual, environment: "staging" })) },
    { name: "another workflow's", token: () => idToken(SITE, (usual) => ({ ...usual, workflow: "other.yml" })) },
    { name: "one for another audience", token: () => idToken(SITE, (usual) => ({ ...usual, audience: "https://api.jive.sh" })) },
    { name: "an expired one", token: () => idToken(SITE, (usual) => ({ ...usual, expiresIn: -300 })) },
    { name: "text that is no token", token: async () => "not-a-token" },
  ])("refuses $name, before npm is asked, without repeating it", async ({ token }) => {
    const sent = await token();
    const answer = await issue(id, SITE, "@acme/site", (usual) => ({ ...usual, maybeIdToken: Option.some(sent) }));
    expect(answer).toMatchObject({ status: "refused" });
    expect(JSON.stringify(answer)).not.toContain(sent);
    expect(npm.requests).toEqual([]);
  });

  test.each<{ readonly name: string; readonly change: (usual: Issue) => Issue }>([
    { name: "no token", change: (usual) => ({ ...usual, maybeIdToken: Option.none() }) },
    { name: "a build job", change: (usual) => ({ ...usual, step: "build" }) },
    { name: "a context job", change: (usual) => ({ ...usual, step: "context" }) },
    { name: "a job in no environment", change: (usual) => ({ ...usual, maybeEnvironment: Option.none() }) },
    { name: "a grant to administer", change: (usual) => ({ ...usual, permission: "administer" }) },
    { name: "every package at once", change: (usual) => ({ ...usual, name: "*" }) },
  ])("refuses $name", async ({ change }) => {
    expect(await issue(id, SITE, "@acme/site", change)).toMatchObject({ status: "refused" });
    expect(npm.requests).toEqual([]);
  });

  test("refuses a job in no environment for that reason, before its token is read", async () => {
    const answer = await issue(id, SITE, "@acme/site", (usual) => ({ ...usual, maybeIdToken: Option.some("not-a-token"), maybeEnvironment: Option.none() }));
    expect(answer).toMatchObject({ status: "refused", reason: "the job names no GitHub Actions environment" });
  });

  test("refuses a job with no grant on the package", async () => {
    await allow(id, `repository:${SITE.id}`, []);
    expect(await issue(id, SITE, "@acme/site")).toMatchObject({ status: "refused", reason: expect.stringContaining("has no grant") });
    expect(npm.requests).toEqual([]);
  });

  test("is unavailable, never the organization's token, for a package npm has no publisher of for this job", async () => {
    npm.packages.set("@acme/site", maintainedBy("acme-bot"));
    const answer = await issue(id, SITE, "@acme/site");
    expect(answer).toMatchObject({ status: "unavailable" });
    expect(JSON.stringify(answer)).not.toContain(ORGANIZATION_TOKEN);
  });

  test("is unavailable for a package no repository provisioned, before npm is asked", async () => {
    expect(await issue(id, SITE, "@acme/unprovisioned")).toMatchObject({ status: "unavailable" });
    expect(npm.requests).toEqual([]);
  });

  test("refuses a job with no verified identity even for an unprovisioned package", async () => {
    for (const maybeIdToken of [Option.none(), Option.some(await idToken(SITE, (usual) => ({ ...usual, key: forgingKey })))]) {
      expect(await issue(id, SITE, "@acme/unprovisioned", (usual) => ({ ...usual, maybeIdToken }))).toMatchObject({ status: "refused" });
    }
    expect(npm.requests).toEqual([]);
  });

  test("never answers the organization's token, whatever is asked", async () => {
    const answers = await Promise.all([
      issue(id, SITE, "@acme/site"),
      issue(id, SITE, "@acme/docs"),
      read("connection:status", { connection: id, organization: ORGANIZATION }),
      run("packages:get", { connection: id, caller: callerOf(SITE), id: "@acme/site" }),
    ]);
    expect(JSON.stringify(answers)).not.toContain(ORGANIZATION_TOKEN);
  });
});

describe("the connection", () => {
  test("refuses an immutable-id grant npm cannot compare, before asking npm", async () => {
    const id = await connectForBoth();
    await provision({ connection: id, repository: SITE, name: "@acme/site" });
    await allow(id, `repository:${SITE.id}`, [{ resourceType: "package", instance: "@acme/site", permission: "publish", immutableId: "former-package" }]);
    npm.requests = [];
    expect(await run("packages:get", { connection: id, caller: callerOf(SITE), id: "@acme/site" })).toEqual({ status: "missing" });
    expect(await issue(id, SITE, "@acme/site")).toMatchObject({ status: "refused" });
    expect(npm.requests).toEqual([]);
  });

  test("refuses registry metadata that echoes the sealed account token", async () => {
    const id = await connectForBoth();
    npm.packages.set("@acme/site", {
      ...maintainedBy("acme-bot"),
      trust: [{ ...SITE_PUBLISHER, claims: { ...SITE_PUBLISHER.claims, workflow_ref: { file: ORGANIZATION_TOKEN } } }],
    });
    const answer = await run("packages:get", { connection: id, caller: callerOf(SITE), id: "@acme/site" });
    expect(answer).toMatchObject({ status: "refused" });
    expect(JSON.stringify(answer)).not.toContain(ORGANIZATION_TOKEN);
  });

  test("stores the token sealed", async () => {
    await connect();
    expect(JSON.stringify(await t.run(async (ctx) => await ctx.db.query("connections").withIndex("by_creation_time").take(256)))).not.toContain(
      ORGANIZATION_TOKEN,
    );
  });

  test("ends a token Jive made for it", async () => {
    expect(await run("connection:disconnect", { connection: await connect({ ...SESSION(), endable: true }), organization: ORGANIZATION })).toEqual({
      status: "disconnected",
    });
    expect(npm.endedTokens).toEqual([ORGANIZATION_TOKEN]);
  });

  test("leaves alone a token the organization's pipelines also use", async () => {
    expect(await run("connection:disconnect", { connection: await connect(), organization: ORGANIZATION })).toEqual({ status: "disconnected" });
    expect(npm.endedTokens).toEqual([]);
  });

  test("refuses a token npm doesn't know", async () => {
    const answer = await connectSession({ ...SESSION(), token: "unknown-npm-token" });
    expect(answer).toMatchObject({ status: "refused" });
    expect(JSON.stringify(answer)).not.toContain("unknown-npm-token");
  });
});

describe("resource types", () => {
  test.each([
    { name: "organizations", requested: [ORGANIZATIONS] },
    { name: "packages", requested: [PACKAGES] },
    { name: "both types", requested: [ORGANIZATIONS, PACKAGES] },
  ])("a browser sign-in for $name asks npm for its session and warns that it acts as the whole account", async ({ requested }) => {
    const answer = await read("connection:request", { requested });
    expect(answer).toMatchObject({ status: "ready", request: { scopes: [], parameters: {} }, warning: expect.stringContaining("acts as your npm account") });
  });

  test("a browser sign-in serves exactly the types its person checked", async () => {
    const owner = "acme-owner";
    const answer = await run("deviceSignIn:start", { owner, organization: ORGANIZATION, requested: [PACKAGES] });
    expect(answer).toMatchObject({ status: "started", verificationUrlComplete: "https://www.npmjs.com/login?next=/login/cli/1" });
    const started = Schema.decodeUnknownSync(Schema.Struct({ requestId: Schema.String }))(answer);
    // npm's login asks to be polled no sooner than every five seconds: the test moves that moment to now.
    await t.run(async (ctx) => {
      for (const { _id, state } of await ctx.db.query("deviceSignIns").withIndex("by_creation_time").take(256)) {
        if (state.status === "waiting") await ctx.db.patch(_id, { state: { ...state, pollAt: 0 } });
      }
    });
    const polled = await run("deviceSignIn:poll", {
      owner,
      requestId: started.requestId,
      organization: ORGANIZATION,
      uses: [{ organization: ORGANIZATION, reach: ["*"] }],
    });
    expect(polled).toMatchObject({ status: "connected", account: "acme-bot" });
    expect((await accounts()).map(({ resources }) => resources)).toEqual([[PACKAGES]]);
  });

  test("refuses a type npm's connector doesn't offer before npm is asked", async () => {
    const started = await run("deviceSignIn:start", {
      owner: "acme-owner",
      organization: ORGANIZATION,
      requested: [{ provider: "package-registry", resourceType: "repository" }],
    });
    expect(started).toMatchObject({ status: "refused" });
    expect(npm.requests).toEqual([]);
  });

  test("a token that isn't a browser session covers no type, so it is refused and left at npm", async () => {
    const answer = await run("connection:connect", {
      organization: ORGANIZATION,
      reach: ["*"],
      requested: [PACKAGES],
      blob: npmBlob({ ...SESSION(), maybeSessionExpiresAt: Option.none() }),
    });
    expect(answer).toMatchObject({ status: "refused" });
    expect(JSON.stringify(answer)).toContain("doesn't cover");
    expect(npm.endedTokens).toEqual([]);
    expect(await read("connection:forOrganization", { organization: ORGANIZATION })).toEqual([]);
  });

  test("a connection stored before types could be checked keeps serving both", async () => {
    await t.run(async (ctx) => {
      await ctx.db.insert("connections", {
        organization: ORGANIZATION,
        system: "npm",
        account: { id: "acme-bot", name: "acme-bot" },
        reach: ["*"],
        sealed: "sealed-before-0.10.0",
        keyVersion: 1,
        ...NO_END,
        refreshable: false,
        refreshLockedUntil: 0,
        connectedAt: 0,
      });
    });
    expect((await accounts()).map(({ resources }) => resources)).toEqual([[ORGANIZATIONS, PACKAGES]]);
  });
});

describe("packages.setup", () => {
  const DEPLOY_SETUP_UPPER = "organization:deploy-setup:550E8400-E29B-41D4-A716-446655440000";
  const NUMERIC_SITE: Repository = SITE;
  const NUMERIC_DOCS: Repository = DOCS;
  const SITE_REF: Args = repositoryRefOf(SITE);

  interface SetupCall {
    readonly holder: string;
    readonly organization: string;
    readonly id: string;
    readonly repository: Args;
    readonly extra: Args;
  }

  const setupPackage = (connection: string, change: (usual: SetupCall) => SetupCall = (usual) => usual) => {
    const input = change({ holder: DEPLOY_SETUP_HOLDER, organization: ORGANIZATION, id: "@acme/site", repository: SITE_REF, extra: {} });
    return run("packages:setup", {
      connection,
      caller: { holder: input.holder, organization: input.organization },
      id: input.id,
      repository: input.repository,
      ...input.extra,
    });
  };

  test("requires an administer grant on the package and refuses callers holding only publish", async () => {
    const id = await connect();
    await allow(id, DEPLOY_SETUP_HOLDER, [everyPackage("publish")]);
    await allow(id, `repository:${NUMERIC_SITE.id}`, [everyPackage("publish")]);
    npm.requests = [];
    expect(await setupPackage(id, (usual) => ({ ...usual, holder: DEPLOY_SETUP_HOLDER }))).toEqual({
      status: "refused",
      reason: expect.stringContaining(`has no grant of "administer" on the package "@acme/site"`),
    });
    expect(await setupPackage(id, (usual) => ({ ...usual, holder: `repository:${NUMERIC_SITE.id}` }))).toEqual({
      status: "refused",
      reason: expect.stringContaining(`has no grant of "administer" on the package "@acme/site"`),
    });
    expect(npm.requests).toEqual([]);
    expect(await rows()).toEqual([]);

    await allow(id, DEPLOY_SETUP_HOLDER, [{ resourceType: "package", instance: "@acme/site", permission: "administer" }]);
    expect(await setupPackage(id, (usual) => ({ ...usual, holder: DEPLOY_SETUP_HOLDER }))).toMatchObject({
      status: "ready",
      resource: { id: "@acme/site", access: "public", publishers: [{ status: "unvalidated" }] },
    });
  });

  test("refuses an immutable-id grant pin on the package before npm is asked", async () => {
    const id = await connect();
    await allow(id, DEPLOY_SETUP_HOLDER, [{ resourceType: "package", instance: "@acme/site", permission: "administer", immutableId: "former-package" }]);
    npm.requests = [];
    expect(await setupPackage(id)).toEqual({
      status: "refused",
      reason: "npm exposes no immutable resource id to compare with this grant",
    });
    expect(npm.requests).toEqual([]);
    expect(await rows()).toEqual([]);
  });

  test.each([
    { name: "the linked repository:<immutableId>", holder: `repository:${NUMERIC_SITE.id}` },
    { name: "a different repository holder", holder: `repository:${NUMERIC_DOCS.id}` },
    { name: "deploy-setup with no UUID", holder: "organization:deploy-setup:" },
    { name: "deploy-setup with a non-UUID suffix", holder: "organization:deploy-setup:not-a-uuid" },
    { name: "deploy-setup with trailing text", holder: `${DEPLOY_SETUP_HOLDER}-extra` },
    { name: "another organization holder", holder: "organization:other" },
    { name: "a person holder", holder: "person:alice" },
    { name: "a workflow holder", holder: "workflow:run-1" },
    { name: "a user holder", holder: "user:alice" },
    { name: "an account holder", holder: "account:owner" },
  ])("refuses $name even when granted administer, before npm is asked", async ({ holder }) => {
    const id = await connect();
    await allow(id, holder, [everyPackage("administer")]);
    npm.requests = [];
    expect(await setupPackage(id, (usual) => ({ ...usual, holder }))).toMatchObject({
      status: "refused",
      reason: "only the organization's deploy setup may set up a package",
    });
    expect(npm.requests).toEqual([]);
    expect(await rows()).toEqual([]);
  });

  test.each([
    { name: "organization:deploy-setup with lowercase UUID", holder: DEPLOY_SETUP_HOLDER },
    { name: "organization:deploy-setup with uppercase UUID", holder: DEPLOY_SETUP_UPPER },
  ])("allows $name when granted administer", async ({ holder }) => {
    const id = await connect();
    await allow(id, holder, [everyPackage("administer")]);
    expect(await setupPackage(id, (usual) => ({ ...usual, holder }))).toMatchObject({
      status: "ready",
      resource: {
        id: "@acme/site",
        name: "@acme/site",
        access: "public",
        publishers: [{ repository: { owner: "acme", name: "site" }, workflowFile: "pipeline.yml", environment: "latest", status: "unvalidated" }],
      },
    });
    expect(await rows()).toMatchObject([{ packageName: "@acme/site", codeRepositoryId: NUMERIC_SITE.id }]);
  });

  test.each<{ readonly name: string; readonly repository: Args }>([
    { name: "a non-GitHub system (gitlab)", repository: { ...SITE_REF, system: "gitlab" } },
    { name: "an empty system", repository: { ...SITE_REF, system: "" } },
    { name: "a capitalized GitHub system", repository: { ...SITE_REF, system: "GitHub" } },
    { name: "an empty repository id", repository: { provider: "git-host", resourceType: "repository", id: "", immutableId: "101" } },
    { name: "a repository id without a slash", repository: { provider: "git-host", resourceType: "repository", id: "acme", immutableId: "101" } },
    {
      name: "a repository id with three segments",
      repository: { provider: "git-host", resourceType: "repository", id: "acme/site/extra", immutableId: "101" },
    },
    { name: "a repository id with a parent segment", repository: { provider: "git-host", resourceType: "repository", id: "acme/..", immutableId: "101" } },
    { name: "a repository id with query syntax", repository: { provider: "git-host", resourceType: "repository", id: "acme/site?x", immutableId: "101" } },
    { name: "parts with mismatched organization", repository: { ...SITE_REF, parts: { organization: "other", name: "site" } } },
    { name: "parts with mismatched name", repository: { ...SITE_REF, parts: { organization: "acme", name: "other" } } },
    { name: "parts using owner instead of organization", repository: { ...SITE_REF, parts: { owner: "acme", name: "site" } } },
    { name: "parts missing name", repository: { ...SITE_REF, parts: { organization: "acme" } } },
    { name: "parts with an unexpected extra key", repository: { ...SITE_REF, parts: { organization: "acme", name: "site", extra: "x" } } },
    { name: "a missing immutableId", repository: { provider: "git-host", resourceType: "repository", id: "acme/site", system: "github" } },
    { name: "an empty immutableId", repository: { ...SITE_REF, immutableId: "" } },
    { name: "a non-numeric immutableId", repository: { ...SITE_REF, immutableId: "site" } },
    { name: "a negative immutableId", repository: { ...SITE_REF, immutableId: "-101" } },
    { name: "an overlong immutableId", repository: { ...SITE_REF, immutableId: "1".repeat(21) } },
  ])("refuses $name before npm is asked", async ({ repository }) => {
    const id = await connect();
    await allow(id, DEPLOY_SETUP_HOLDER, [everyPackage("administer")]);
    npm.requests = [];
    expect(await setupPackage(id, (usual) => ({ ...usual, repository }))).toMatchObject({ status: "refused" });
    expect(npm.requests).toEqual([]);
    expect(await rows()).toEqual([]);
  });

  test("rejects non-git-host or non-repository resource references at the validator boundary", async () => {
    const id = await connect();
    await allow(id, DEPLOY_SETUP_HOLDER, [everyPackage("administer")]);
    npm.requests = [];
    await expect(setupPackage(id, (usual) => ({ ...usual, repository: { ...SITE_REF, provider: "package-registry" } }))).rejects.toThrow();
    await expect(setupPackage(id, (usual) => ({ ...usual, repository: { ...SITE_REF, resourceType: "organization" } }))).rejects.toThrow();
    expect(npm.requests).toEqual([]);
  });

  test("accepts omitted system and parts, case-insensitive matching parts, and custom access, workflowFile and environment", async () => {
    const id = await connect();
    await allow(id, DEPLOY_SETUP_HOLDER, [everyPackage("administer")]);
    expect(
      await setupPackage(id, (usual) => ({
        ...usual,
        id: "@acme/minimal",
        repository: { provider: "git-host", resourceType: "repository", id: "acme/site", immutableId: NUMERIC_SITE.id },
      })),
    ).toMatchObject({ status: "ready", resource: { id: "@acme/minimal", access: "public" } });

    expect(
      await setupPackage(id, (usual) => ({
        ...usual,
        id: "@acme/custom",
        repository: {
          provider: "git-host",
          resourceType: "repository",
          id: "acme/site",
          parts: { organization: "Acme", name: "Site" },
          immutableId: NUMERIC_SITE.id,
        },
        extra: { access: "restricted", workflowFile: "release.yml", environment: "production" },
      })),
    ).toMatchObject({
      status: "ready",
      resource: {
        id: "@acme/custom",
        access: "restricted",
        publishers: [{ repository: { owner: "acme", name: "site" }, workflowFile: "release.yml", environment: "production", status: "unvalidated" }],
      },
    });
  });

  test.each([
    { name: "an empty environment", extra: { environment: "" } },
    { name: "a whitespace environment", extra: { environment: " " } },
    { name: "an empty workflowFile", extra: { workflowFile: "" } },
    { name: "a workflowFile containing a slash", extra: { workflowFile: "../pipeline.yml" } },
  ])("refuses $name before npm is asked", async ({ extra }) => {
    const id = await connect();
    await allow(id, DEPLOY_SETUP_HOLDER, [everyPackage("administer")]);
    npm.requests = [];
    expect(await setupPackage(id, (usual) => ({ ...usual, extra }))).toMatchObject({ status: "refused" });
    expect(npm.requests).toEqual([]);
    expect(await rows()).toEqual([]);
  });

  test("refuses to hijack a package already bound to a different codeRepositoryId, before npm is asked", async () => {
    const id = await connect();
    await allow(id, DEPLOY_SETUP_HOLDER, [everyPackage("administer")]);
    expect(await setupPackage(id)).toMatchObject({ status: "ready" });
    npm.requests = [];
    expect(
      await setupPackage(id, (usual) => ({
        ...usual,
        repository: {
          provider: "git-host",
          resourceType: "repository",
          id: "acme/docs",
          system: "github",
          parts: { organization: "acme", name: "docs" },
          immutableId: NUMERIC_DOCS.id,
        },
      })),
    ).toEqual({ status: "refused", reason: "@acme/site is provisioned for another code repository" });
    expect(npm.requests).toEqual([]);
    expect(await rows()).toMatchObject([{ packageName: "@acme/site", codeRepositoryId: NUMERIC_SITE.id }]);
  });

  test("refuses to hijack a package reserved in packageReservations for a different codeRepositoryId, before npm is asked", async () => {
    const id = await connect();
    await allow(id, DEPLOY_SETUP_HOLDER, [everyPackage("administer")]);
    await t.run(async (ctx) => {
      await ctx.db.insert("packageReservations", { packageName: "@acme/site", codeRepositoryId: NUMERIC_SITE.id, publisherAttempts: [] });
    });
    npm.requests = [];
    expect(
      await setupPackage(id, (usual) => ({
        ...usual,
        repository: {
          provider: "git-host",
          resourceType: "repository",
          id: "acme/docs",
          immutableId: NUMERIC_DOCS.id,
        },
      })),
    ).toEqual({ status: "refused", reason: "@acme/site is provisioned for another code repository" });
    expect(npm.requests).toEqual([]);
    expect(await rows()).toEqual([]);
    expect(await t.run(async (ctx) => await ctx.db.query("packageReservations").withIndex("by_creation_time").take(256))).toMatchObject([
      { packageName: "@acme/site", codeRepositoryId: NUMERIC_SITE.id },
    ]);
  });

  test("is idempotent on repeat deploys and updates trusted publishing when the repository is renamed with the same immutableId", async () => {
    const id = await connect();
    await allow(id, DEPLOY_SETUP_HOLDER, [everyPackage("administer")]);
    await allow(id, `repository:${NUMERIC_SITE.id}`, [everyPackage("publish"), everyPackage("administer")]);
    expect(await setupPackage(id)).toMatchObject({ status: "ready" });

    // Repeat deploy for the same repository changes nothing at npm.
    npm.requests = [];
    expect(await setupPackage(id)).toMatchObject({ status: "ready" });
    expect(npm.requests.filter((request) => !request.startsWith("GET"))).toEqual([]);

    // Repository renamed under the same lasting numeric immutableId registers the new owner/name publisher.
    const renamed: Repository = { id: NUMERIC_SITE.id, owner: "acme", name: "site-renamed" };
    npm.requests = [];
    expect(
      await setupPackage(id, (usual) => ({
        ...usual,
        repository: {
          provider: "git-host",
          resourceType: "repository",
          id: "acme/site-renamed",
          system: "github",
          parts: { organization: "acme", name: "site-renamed" },
          immutableId: NUMERIC_SITE.id,
        },
      })),
    ).toMatchObject({
      status: "ready",
      resource: {
        id: "@acme/site",
        publishers: [{ repository: { owner: "acme", name: "site-renamed" }, workflowFile: "pipeline.yml", environment: "latest", status: "unvalidated" }],
      },
    });
    expect(await rows()).toMatchObject([{ packageName: "@acme/site", codeRepositoryId: NUMERIC_SITE.id }]);
    expect(await issue(id, renamed, "@acme/site")).toMatchObject({ status: "issued", variables: { NPM_TOKEN: "publishes-only:@acme/site" } });
  });

  test("a package provisioned via deploy-setup works for repository:<immutableId> across issue, get, update and remove, while refusing other repositories", async () => {
    const id = await connect();
    await allow(id, DEPLOY_SETUP_HOLDER, [everyPackage("administer")]);
    await allow(id, `repository:${NUMERIC_SITE.id}`, [everyPackage("publish"), everyPackage("administer")]);
    await allow(id, `repository:${NUMERIC_DOCS.id}`, [everyPackage("publish"), everyPackage("administer")]);

    expect(await setupPackage(id)).toMatchObject({ status: "ready" });
    expect(await read("resource:packagesOfCodeRepositories", { codeRepositoryIds: [NUMERIC_SITE.id] })).toMatchObject([
      { packageName: "@acme/site", codeRepositoryId: NUMERIC_SITE.id },
    ]);

    // Bound repository succeeds on issue, get, update, remove.
    expect(await issue(id, NUMERIC_SITE, "@acme/site")).toMatchObject({ status: "issued", variables: { NPM_TOKEN: "publishes-only:@acme/site" } });
    expect(await run("packages:get", { connection: id, caller: callerOf(NUMERIC_SITE), id: "@acme/site" })).toMatchObject({
      status: "found",
      resource: { id: "@acme/site" },
    });

    // Another repository is refused across every operation, before npm is asked.
    npm.requests = [];
    expect(await issue(id, NUMERIC_DOCS, "@acme/site")).toMatchObject({ status: "refused", reason: expect.stringContaining("another code repository") });
    expect(await run("packages:get", { connection: id, caller: callerOf(NUMERIC_DOCS), id: "@acme/site" })).toEqual({ status: "missing" });
    expect(await run("packages:update", { connection: id, caller: callerOf(NUMERIC_DOCS), id: "@acme/site", changes: { access: "restricted" } })).toMatchObject(
      { status: "refused", reason: expect.stringContaining("another code repository") },
    );
    expect(
      await run("packages:update", { connection: id, caller: callerOf(NUMERIC_DOCS), id: "@acme/site", changes: { publishers: publishersOf(NUMERIC_DOCS) } }),
    ).toEqual({ status: "refused", reason: "trusted publishers are configured only through packages.setup" });
    expect(await run("packages:remove", { connection: id, caller: callerOf(NUMERIC_DOCS), id: "@acme/site" })).toMatchObject({
      status: "refused",
      reason: expect.stringContaining("another code repository"),
    });
    expect(npm.requests).toEqual([]);

    // Bound repository can update non-publisher fields and remove the package, while publisher updates are refused.
    expect(
      await run("packages:update", { connection: id, caller: callerOf(NUMERIC_SITE), id: "@acme/site", changes: { publishers: publishersOf(NUMERIC_SITE) } }),
    ).toEqual({ status: "refused", reason: "trusted publishers are configured only through packages.setup" });
    expect(await run("packages:update", { connection: id, caller: callerOf(NUMERIC_SITE), id: "@acme/site", changes: { access: "restricted" } })).toMatchObject(
      { status: "ready", resource: { id: "@acme/site", access: "restricted" } },
    );
    expect(await run("packages:remove", { connection: id, caller: callerOf(NUMERIC_SITE), id: "@acme/site" })).toEqual({ status: "removed" });
  });

  test("returns passkeyApproval when npm guards writes and inProgress when another call holds the claim", async () => {
    const id = await connect();
    await allow(id, DEPLOY_SETUP_HOLDER, [everyPackage("administer")]);
    npm.guarded = true;
    expect(await setupPackage(id)).toMatchObject({
      status: "passkeyApproval",
      url: SECURITY_KEY_PAGE,
      rpId: "www.npmjs.com",
    });
    expect(await rows()).toEqual([]);

    npm.guarded = false;
    await t.run(async (ctx) => {
      await ctx.db.insert("provisioningClaims", { packageName: "@acme/site", holder: "other-job", expiresAt: Date.now() + 60_000 });
    });
    npm.requests = [];
    expect(await setupPackage(id)).toEqual({ status: "inProgress", retryAfterSeconds: 10 });
    expect(npm.requests).toEqual([]);
  });
});

test("connection.options exposes npm's single sign-in option with flat setup metadata and passkey step", async () => {
  expect(await read("connection:options", {})).toEqual([
    {
      id: "default",
      label: "Account (device sign-in)",
      description: "Sign in with your npm account in the browser.",
      canonicalType: "account",
      signInHost: "npmjs.com",
      deviceCodeHasUserCode: false,
      inputs: [],
      steps: [{ kind: "device-code" }, { kind: "done" }],
      setupSteps: [{ _tag: "OrganizationPasskey", step: "passkey", rpId: NPM_RP_ID }],
    },
  ]);
});

test("connection.setupSteps exposes npm's organization passkey setup step descriptor", async () => {
  expect(await read("connection:setupSteps", {})).toEqual([{ _tag: "OrganizationPasskey", step: "passkey", rpId: NPM_RP_ID }]);
});

test("connection.schema exposes package-registry resource types, permissionCapabilities, and package.setup", async () => {
  const Setup = Schema.Struct({
    requires: Schema.String,
    resourceArguments: Schema.Array(
      Schema.Struct({
        argument: Schema.String,
        provider: Schema.String,
        resourceType: Schema.String,
        optional: Schema.Boolean,
      }),
    ),
    args: Schema.Record(Schema.String, Schema.Struct({ optional: Schema.Boolean })),
  });
  const Provider = Schema.Struct({
    provider: Schema.String,
    resourceTypes: Schema.Array(
      Schema.Struct({
        name: Schema.String,
        module: Schema.String,
        permissions: Schema.Array(Schema.String),
        permissionCapabilities: Schema.OptionFromOptionalKey(Schema.Record(Schema.String, Schema.Array(Schema.String))),
        setup: Schema.OptionFromOptionalKey(Setup),
      }),
    ),
  });
  const decoded = Schema.decodeUnknownSync(Schema.Array(Provider))(await read("connection:schema", {}));
  expect(
    decoded.map(({ provider, resourceTypes }) => ({
      provider,
      resourceTypes: resourceTypes.map(({ name, module, permissions, setup }) => ({ name, module, permissions, setup })),
    })),
  ).toEqual([
    {
      provider: "package-registry",
      resourceTypes: [
        { name: "organization", module: "organizations", permissions: ["read"], setup: Option.none() },
        {
          name: "package",
          module: "packages",
          permissions: ["publish", "administer"],
          setup: Option.some({
            requires: "administer",
            resourceArguments: [{ argument: "repository", provider: "git-host", resourceType: "repository", optional: false }],
            args: {
              access: { optional: true },
              workflowFile: { optional: true },
              environment: { optional: true },
            },
          }),
        },
      ],
    },
  ]);
  const resourceTypes = decoded.flatMap((provider) => provider.resourceTypes);
  for (const resourceType of resourceTypes) {
    expect(Option.isSome(resourceType.permissionCapabilities)).toBe(true);
    if (Option.isSome(resourceType.permissionCapabilities)) {
      const capabilities = resourceType.permissionCapabilities.value;
      expect(Object.keys(capabilities).sort()).toEqual([...resourceType.permissions].sort());
      for (const entries of Object.values(capabilities)) {
        expect(entries.length).toBeGreaterThan(0);
        expect(entries.every((entry) => entry.trim().length > 0)).toBe(true);
      }
    }
  }
});
