import { afterAll, beforeAll, beforeEach, describe, expect, test } from "bun:test";
import { convexTest, type TestConvex } from "convex-test";
import { makeFunctionReference } from "convex/server";
import { exportJWK, generateKeyPair, SignJWT } from "jose";
import { npmBlob } from "../src/blob";
import { npmIdentity } from "../src/client/index";
import * as connection from "../src/component/connection";
import * as deviceSignIn from "../src/component/deviceSignIn";
import { EVERY_RESOURCE_TYPE, NPM_SESSION_MINUTES } from "../src/component/npm/credential";
import * as organizations from "../src/component/organizations";
import * as packages from "../src/component/packages";
import * as passkeyReference from "../src/component/passkeyReference";
import * as resource from "../src/component/resource";
import schema from "../src/component/schema";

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
  expect(npmIdentity).toEqual({ system: "npm", name: "npm", connectHosts: [],
    connect: { inputs: [], steps: [{ kind: "device-code" }, { kind: "done" }] },
  });
});

const ORGANIZATION_TOKEN = "organization-npm-token";
const OTHER_ACCOUNT_TOKEN = "other-account-npm-token";
/** The session npm's browser login gives once its person approves. */
const BROWSER_SESSION_TOKEN = "browser-login-session-token";
const USERNAMES = new Map([[ORGANIZATION_TOKEN, "acme-bot"], [OTHER_ACCOUNT_TOKEN, "other-bot"], [BROWSER_SESSION_TOKEN, "acme-bot"]]);
const ORGANIZATIONS = { provider: "package-registry", resourceType: "organization" };
const PACKAGES = { provider: "package-registry", resourceType: "package" };
const OTHER_ORGANIZATION = "another-organization";
const ORGANIZATION = "acme-organization";
const SECURITY_KEY_PAGE = "https://www.npmjs.com/auth/cli/1";

interface FakePackage {
  readonly maintainers: ReadonlyArray<string>;
  readonly trust: Array<{ readonly id: string; readonly type: string; readonly claims: { readonly repository: string; readonly workflow_ref: { readonly file: string }; readonly environment?: string } }>;
}

const npm = {
  packages: new Map<string, FakePackage>(),
  requests: [] as Array<string>,
  endedTokens: [] as Array<string>,
  /** npm answers every write with its security-key page. */
  guarded: false,
  /** Runs while npm handles the registration of a publisher. */
  onAddPublisher: async () => {},
};

let server: ReturnType<typeof Bun.serve>;
let signingKey: CryptoKey;
let forgingKey: CryptoKey;
let t: TestConvex<typeof schema>;

/** The package's name in a path as npm reads it: case-sensitive. */
const packageIn = (segment: string) => decodeURIComponent(segment);
const guarded = () => Response.json({ authUrl: SECURITY_KEY_PAGE, doneUrl: "https://registry.npmjs.org/-/v1/done?authId=1" }, { status: 401 });

beforeAll(async () => {
  const github = await generateKeyPair("RS256", { extractable: true });
  const forger = await generateKeyPair("RS256", { extractable: true });
  signingKey = github.privateKey;
  forgingKey = forger.privateKey;
  const jwk = { ...(await exportJWK(github.publicKey)), kid: "key-1", alg: "RS256", use: "sig" };
  server = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    async fetch(request) {
      const { pathname } = new URL(request.url);
      if (pathname === "/github-keys") return Response.json({ keys: [jwk] });
      npm.requests.push(`${request.method} ${pathname}`);
      const bearer = (request.headers.get("authorization") ?? "").replace("Bearer ", "");
      const username = USERNAMES.get(bearer);
      if (pathname === "/-/whoami") return username === undefined ? new Response("no", { status: 401 }) : Response.json({ username });
      if (pathname === "/-/v1/login" && request.method === "POST") {
        return Response.json({ loginUrl: "https://www.npmjs.com/login?next=/login/cli/1", doneUrl: `http://127.0.0.1:${server.port}/-/v1/done?sessionId=1` });
      }
      if (pathname === "/-/v1/done") return Response.json({ token: BROWSER_SESSION_TOKEN });
      const ended = pathname.match(/^\/-\/npm\/v1\/tokens\/token\/([^/]+)$/) ?? pathname.match(/^\/-\/user\/token\/([^/]+)$/);
      if (ended !== null && request.method === "DELETE") {
        npm.endedTokens.push(decodeURIComponent(ended[1]!));
        return new Response(null, { status: 204 });
      }
      if (pathname === "/-/org/acme/package") {
        return Response.json(Object.fromEntries([...npm.packages.keys()].map((name) => [name, "read-write"])));
      }
      const exchange = pathname.match(/^\/-\/npm\/v1\/oidc\/token\/exchange\/package\/([^/]+)$/);
      if (exchange !== null) {
        const name = packageIn(exchange[1]!);
        const claims = JSON.parse(Buffer.from(bearer.split(".")[1]!, "base64url").toString());
        const trusted = npm.packages.get(name)?.trust.some((one) => one.claims.repository === claims.repository && one.claims.environment === claims.environment) ?? false;
        return trusted ? Response.json({ token_type: "oidc", token: `publishes-only:${name}`, expires: new Date(Date.now() + 3_600_000).toISOString() }, { status: 201 }) : new Response("no", { status: 404 });
      }
      const trust = pathname.match(/^\/-\/package\/([^/]+)\/trust(?:\/([^/]+))?$/);
      if (trust !== null) {
        const found = npm.packages.get(packageIn(trust[1]!));
        if (found === undefined) return new Response("no", { status: 404 });
        if (request.method === "GET") return Response.json(found.trust);
        if (npm.guarded) return guarded();
        await npm.onAddPublisher();
        const [config]: Array<any> = await request.json();
        found.trust.push({ id: `trust-${found.trust.length + 1}`, type: config.type, claims: config.claims });
        return Response.json([config]);
      }
      const visibility = pathname.match(/^\/-\/package\/([^/]+)\/visibility$/);
      if (visibility !== null) return Response.json({ [packageIn(visibility[1]!)]: "public" });
      const name = packageIn(pathname.slice(1));
      if (request.method === "PUT") {
        if (bearer.startsWith("publishes-only:")) {
          return name === bearer.slice("publishes-only:".length)
            ? Response.json({ ok: true })
            : new Response("token does not allow this package", { status: 403 });
        }
        if (npm.guarded) return guarded();
        npm.packages.set(name, { maintainers: [username!], trust: [] });
        return Response.json({ ok: true });
      }
      const found = npm.packages.get(name);
      return found === undefined ? new Response("no", { status: 404 }) : Response.json({ name, maintainers: found.maintainers.map((one) => ({ name: one })), versions: {} });
    },
  });
  process.env["CONNECTION_KEY"] = `1:${btoa(String.fromCharCode(...new Uint8Array(32).fill(7)))}`;
  process.env["NPM_REGISTRY_URL"] = `http://127.0.0.1:${server.port}`;
  process.env["GITHUB_ACTIONS_JWKS_URL"] = `http://127.0.0.1:${server.port}/github-keys`;
});

afterAll(async () => {
  for (const name of ["CONNECTION_KEY", "NPM_REGISTRY_URL", "GITHUB_ACTIONS_JWKS_URL"]) delete process.env[name];
  await server.stop(true);
});

beforeEach(() => {
  npm.packages.clear();
  npm.requests.length = 0;
  npm.endedTokens.length = 0;
  npm.guarded = false;
  npm.onAddPublisher = async () => {};
  t = convexTest(schema, modules);
});

const action = (name: string) => makeFunctionReference<"action">(name);
const mutation = (name: string) => makeFunctionReference<"mutation">(name);
const query = (name: string) => makeFunctionReference<"query">(name);

interface Repository {
  readonly id: string;
  readonly owner: string;
  readonly name: string;
}
const SITE: Repository = { id: "site", owner: "acme", name: "site" };
const DOCS: Repository = { id: "docs", owner: "acme", name: "docs" };

const callerOf = (repository: Repository, organization = ORGANIZATION) => ({ holder: `repository:${repository.id}`, organization });
const everyPackage = (permission: string) => ({ resourceType: "package", instance: "*", permission });
const publishersOf = (repository: Repository) => [{ repository: { owner: repository.owner, name: repository.name }, workflowFile: "pipeline.yml", environment: "latest" }];

/** What the device sign-in hands `connection.connect`: a session from npm's browser login. */
const sessionBlob = (input: { readonly token: string; readonly endable: boolean; readonly passkeyId?: string }): string => npmBlob({
  ...input, sessionExpiresAt: Date.now() + NPM_SESSION_MINUTES * 60 * 1000,
});

const connectSession = (input: { readonly token: string; readonly endable?: boolean; readonly passkeyId?: string }) =>
  t.action(action("connection:connect"), {
    organization: ORGANIZATION, reach: ["*"], requested: [...EVERY_RESOURCE_TYPE],
    blob: sessionBlob({ token: input.token, endable: input.endable ?? false, ...(input.passkeyId === undefined ? {} : { passkeyId: input.passkeyId }) }),
  });

const connect = async (input: { readonly token?: string; readonly endable?: boolean; readonly passkeyId?: string } = {}): Promise<string> => {
  const answer = await connectSession({ ...input, token: input.token ?? ORGANIZATION_TOKEN });
  expect(answer).toMatchObject({ status: "connected", account: { id: "acme-bot" } });
  return answer.connection;
};

/** A connection both repositories hold every package permission on, so only the binding separates them. */
const connectForBoth = async (input: { readonly passkeyId?: string } = {}): Promise<string> => {
  const id = await connect(input);
  for (const repository of [SITE, DOCS]) await t.mutation(mutation("connection:allow"), { connection: id, organization: ORGANIZATION, holder: `repository:${repository.id}`, grants: [everyPackage("publish"), everyPackage("administer")] });
  return id;
};

test("single-account installations let the npm account reconnect without changing its connection ID", async () => {
  const previous = process.env.REQUIRE_ACCOUNT_ACTIVATION;
  process.env.REQUIRE_ACCOUNT_ACTIVATION = "true";
  try {
    const first = await connect();
    const different = await connectSession({ token: OTHER_ACCOUNT_TOKEN });
    expect(different).toMatchObject({ status: "refused" });
    expect(await connect()).toBe(first);
  } finally {
    if (previous === undefined) delete process.env.REQUIRE_ACCOUNT_ACTIVATION;
    else process.env.REQUIRE_ACCOUNT_ACTIVATION = previous;
  }
});

const create = (input: { readonly connection: string; readonly repository: Repository; readonly name: string; readonly organization?: string }) =>
  t.action(action("packages:create"), {
    connection: input.connection,
    caller: callerOf(input.repository, input.organization),
    spec: { name: input.name, access: "public", publishers: publishersOf(input.repository) },
  });

const idToken = (input: { readonly repository: Repository; readonly key?: CryptoKey; readonly environment?: string; readonly workflow?: string; readonly audience?: string; readonly expiresIn?: number }) =>
  new SignJWT({
    repository: `${input.repository.owner}/${input.repository.name}`,
    environment: input.environment ?? "latest",
    workflow_ref: `${input.repository.owner}/${input.repository.name}/.github/workflows/${input.workflow ?? "pipeline.yml"}@refs/heads/main`,
    job_workflow_ref: "jive-sh/jive/.github/workflows/reusable-pipeline.yml@refs/heads/main",
    repository_id: input.repository.id === SITE.id ? "101" : "102",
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
    .setAudience(input.audience ?? "npm:registry.npmjs.org")
    .setIssuedAt()
    .setExpirationTime(Math.floor(Date.now() / 1000) + (input.expiresIn ?? 300))
    .sign(input.key ?? signingKey);

const issue = (input: {
  readonly connection: string;
  readonly repository: Repository;
  readonly name: string;
  readonly token: string | null;
  readonly step?: string;
  readonly environment?: string | null;
  readonly caller?: { readonly holder: string; readonly organization: string };
  readonly permission?: string;
}) =>
  t.action(action("connection:issue"), {
    connection: input.connection,
    caller: input.caller ?? callerOf(input.repository),
    grant: { resourceType: "package", instance: input.name, permission: input.permission ?? "publish" },
    job: { repository: input.repository, environment: input.environment === undefined ? "latest" : input.environment, step: input.step ?? "deploy", idToken: input.token },
  });

const rows = () => t.run(async (ctx) => await ctx.db.query("packages").collect());

describe("packages.create", () => {
  test("leaves an active provisioning claim alone without asking npm", async () => {
    const id = await connectForBoth();
    await t.run(async (ctx) => { await ctx.db.insert("provisioningClaims", { packageName: "@acme/site", holder: "other-job", expiresAt: Date.now() + 60_000 }); });
    npm.requests.length = 0;
    expect(await create({ connection: id, repository: SITE, name: "@acme/site" })).toMatchObject({ status: "inProgress", retryAfterSeconds: 10 });
    expect(npm.requests).toEqual([]);
    expect(await rows()).toEqual([]);
    expect(await t.run(async (ctx) => await ctx.db.query("provisioningClaims").collect())).toMatchObject([{ holder: "other-job" }]);
  });

  test.each([
    { name: "no publisher", publishers: [] },
    { name: "a publisher with no environment", publishers: [{ repository: { owner: SITE.owner, name: SITE.name }, workflowFile: "pipeline.yml", environment: "" }] },
  ])("refuses $name before any npm request or claim", async ({ publishers }) => {
    const id = await connectForBoth();
    npm.requests.length = 0;
    expect(await t.action(action("packages:create"), { connection: id, caller: callerOf(SITE), spec: { name: "@acme/site", access: "public", publishers } })).toMatchObject({ status: "refused" });
    expect(npm.requests).toEqual([]);
    expect(await rows()).toEqual([]);
    expect(await t.run(async (ctx) => await ctx.db.query("provisioningClaims").collect())).toEqual([]);
  });

  test("creates the package, registers the caller's publisher and binds the package to its repository", async () => {
    const id = await connectForBoth();
    expect(await create({ connection: id, repository: SITE, name: "@acme/site" })).toMatchObject({ status: "ready", resource: { id: "@acme/site", publishers: [{ status: "unvalidated" }] } });
    expect(npm.packages.get("@acme/site")?.trust).toMatchObject([{ claims: { repository: "acme/site", workflow_ref: { file: "pipeline.yml" }, environment: "latest" } }]);
    expect(await rows()).toMatchObject([{ packageName: "@acme/site", codeRepositoryId: "site", trustedPublishers: [{ environment: "latest" }] }]);
  });

  test("again changes nothing at npm", async () => {
    const id = await connectForBoth();
    await create({ connection: id, repository: SITE, name: "@acme/site" });
    npm.requests.length = 0;
    expect(await create({ connection: id, repository: SITE, name: "@acme/site" })).toMatchObject({ status: "ready" });
    expect(npm.requests.filter((request) => !request.startsWith("GET"))).toEqual([]);
  });

  test("keeps a row the connector before it stored, whose publisher is still fresh", async () => {
    const id = await connectForBoth();
    const registeredAt = Date.now() - 60_000;
    npm.packages.set("@acme/site", { maintainers: ["acme-bot"], trust: [{ id: "trust-1", type: "github", claims: { repository: "acme/site", workflow_ref: { file: "pipeline.yml" }, environment: "latest" } }] });
    await t.run(async (ctx) => { await ctx.db.insert("packages", { packageName: "@acme/site", codeRepositoryId: "site", trustedPublishers: [{ environment: "latest", registeredAt }], lastProvisionedAt: registeredAt }); });
    expect(await create({ connection: id, repository: SITE, name: "@acme/site" })).toMatchObject({ status: "ready" });
    expect(await rows()).toMatchObject([{ codeRepositoryId: "site", trustedPublishers: [{ environment: "latest", registeredAt }] }]);
  });

  test("answers npm's page when npm wants its security key, binding nothing, and lets the next caller in", async () => {
    const id = await connectForBoth();
    npm.guarded = true;
    expect(await create({ connection: id, repository: SITE, name: "@acme/site" })).toMatchObject({ status: "passkeyApproval", url: SECURITY_KEY_PAGE, rpId: "www.npmjs.com" });
    expect(await rows()).toEqual([]);
    npm.guarded = false;
    expect(await create({ connection: id, repository: SITE, name: "@acme/site" })).toMatchObject({ status: "ready" });
  });

  test("a guarded write names the passkey reference carried on the connection", async () => {
    const id = await connectForBoth({ passkeyId: "org-passkey-1" });
    npm.guarded = true;
    expect(await create({ connection: id, repository: SITE, name: "@acme/site" })).toMatchObject({
      status: "passkeyApproval", url: SECURITY_KEY_PAGE, rpId: "www.npmjs.com", passkeyId: "org-passkey-1",
    });
  });

  test("a noted passkey reference is used when the connection blob has none", async () => {
    const id = await connectForBoth();
    expect(await t.mutation(mutation("passkeyReference:note"), { organization: ORGANIZATION, passkeyId: "noted-passkey" })).toBeNull();
    npm.guarded = true;
    expect(await create({ connection: id, repository: SITE, name: "@acme/site" })).toMatchObject({
      status: "passkeyApproval", rpId: "www.npmjs.com", passkeyId: "noted-passkey",
    });
  });

  test("refuses a package the account doesn't maintain", async () => {
    const id = await connectForBoth();
    npm.packages.set("@acme/site", { maintainers: ["someone-else"], trust: [] });
    expect(await create({ connection: id, repository: SITE, name: "@acme/site" })).toMatchObject({ status: "refused", reason: expect.stringContaining("does not maintain it") });
  });
});

describe("a package bound to one repository", () => {
  let id: string;
  beforeEach(async () => {
    id = await connectForBoth();
    await create({ connection: id, repository: SITE, name: "@acme/site" });
    npm.requests.length = 0;
  });

  test("is refused to another that holds every package permission, before npm is asked", async () => {
    expect(await create({ connection: id, repository: DOCS, name: "@acme/site" })).toMatchObject({ status: "refused", reason: expect.stringContaining("another code repository") });
    expect(await t.action(action("packages:update"), { connection: id, caller: callerOf(DOCS), id: "@acme/site", changes: { publishers: publishersOf(DOCS) } })).toMatchObject({ status: "refused" });
    expect(await t.action(action("packages:remove"), { connection: id, caller: callerOf(DOCS), id: "@acme/site" })).toMatchObject({ status: "refused" });
    expect(await t.action(action("packages:get"), { connection: id, caller: callerOf(DOCS), id: "@acme/site" })).toEqual({ status: "missing" });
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
    expect(await create({ connection: id, repository: DOCS, name })).toMatchObject({ status: "refused" });
    expect(npm.requests).toEqual([]);
    for (const [call, args] of Object.entries({ get: {}, update: { changes: { publishers: publishersOf(DOCS) } }, remove: {} })) {
      const answer = await t.action(action(`packages:${call}`), { connection: id, caller: callerOf(DOCS), id: name, ...args });
      expect(["missing", "refused"]).toContain(answer.status);
    }
    expect(await issue({ connection: id, repository: DOCS, name, token: await idToken({ repository: DOCS }) })).toMatchObject({ status: "refused" });
    expect(npm.requests).toEqual([]);
    expect(npm.packages.get("@acme/site")?.trust).toHaveLength(1);
    expect(await rows()).toHaveLength(1);
  });

  test("isn't written by a provisioning that outlived its claim and lost the package", async () => {
    npm.packages.set("@acme/new", { maintainers: ["acme-bot"], trust: [] });
    npm.onAddPublisher = async () => {
      await t.run(async (ctx) => { await ctx.db.insert("packages", { packageName: "@acme/new", codeRepositoryId: "docs", trustedPublishers: [], lastProvisionedAt: 1 }); });
    };
    expect(await create({ connection: id, repository: SITE, name: "@acme/new" })).toMatchObject({ status: "refused", reason: expect.stringContaining("another code repository") });
    expect((await rows()).find((row) => row.packageName === "@acme/new")).toMatchObject({ codeRepositoryId: "docs", trustedPublishers: [], lastProvisionedAt: 1 });
  });

  test("only the reserving repository can recover an accepted publisher after losing its claim", async () => {
    const name = "@acme/pending";
    npm.packages.set(name, { maintainers: ["acme-bot"], trust: [] });
    npm.onAddPublisher = async () => {
      await t.run(async (ctx) => {
        const claim = await ctx.db.query("provisioningClaims").withIndex("by_package_name", (q) => q.eq("packageName", name)).unique();
        if (claim !== null) await ctx.db.patch(claim._id, { expiresAt: 0 });
      });
    };
    expect(await create({ connection: id, repository: SITE, name })).toMatchObject({ status: "inProgress" });
    expect(npm.packages.get(name)?.trust).toHaveLength(1);
    expect((await rows()).some((row) => row.packageName === name)).toBe(false);
    npm.requests.length = 0;
    expect(await issue({ connection: id, repository: SITE, name, token: await idToken({ repository: SITE }) })).toMatchObject({ status: "unavailable" });
    const ready = await t.query(query("resource:packagesOfCodeRepositories"), { codeRepositoryIds: [SITE.id] });
    expect(ready.map(({ packageName }: { packageName: string }) => packageName)).not.toContain(name);
    expect(await create({ connection: id, repository: DOCS, name })).toMatchObject({ status: "refused" });
    const foreign = { connection: id, caller: callerOf(DOCS), id: name };
    expect(await t.action(action("packages:get"), foreign)).toEqual({ status: "missing" });
    expect(await t.action(action("packages:remove"), foreign)).toMatchObject({ status: "refused" });
    expect(npm.requests).toEqual([]);
    npm.onAddPublisher = async () => {};
    expect(await create({ connection: id, repository: SITE, name })).toMatchObject({ status: "ready" });
    expect(npm.requests.every((request) => request.startsWith("GET"))).toBe(true);
    expect((await rows()).find((row) => row.packageName === name)).toMatchObject({ codeRepositoryId: "site", trustedPublishers: [{ environment: "latest" }] });
  });

  test("scope listings require an account holder with a grant", async () => {
    await create({ connection: id, repository: DOCS, name: "@acme/docs" });
    npm.requests.length = 0;
    const list = (holder: string) => t.action(action("packages:list"), { connection: id, caller: { holder, organization: ORGANIZATION }, parent: { scope: "@acme" } });
    expect(await list("repository:site")).toMatchObject({ status: "refused" });
    expect(npm.requests).toEqual([]);
    expect(await list("account:admin")).toMatchObject({ status: "refused" });
    await t.mutation(mutation("connection:allow"), { connection: id, organization: ORGANIZATION, holder: "account:admin", grants: [everyPackage("publish")] });
    const listed = await list("account:admin");
    expect(listed).toMatchObject({ status: "listed" });
    expect(listed.resources.map(({ name }: { name: string }) => name).sort()).toEqual(["@acme/docs", "@acme/site"]);
  });
});

test("a grant on one package doesn't reach another npm keeps under the same letters", async () => {
  const id = await connect();
  await t.mutation(mutation("connection:allow"), { connection: id, organization: ORGANIZATION, holder: "repository:docs", grants: [{ resourceType: "package", instance: "jsonstream", permission: "publish" }] });
  npm.packages.set("JSONStream", { maintainers: ["acme-bot"], trust: [] });
  expect(await create({ connection: id, repository: DOCS, name: "JSONStream" })).toMatchObject({ status: "refused" });
  expect(npm.packages.get("JSONStream")?.trust).toEqual([]);
});

describe("another organization", () => {
  test("is refused holding the same grant, before npm is asked", async () => {
    const id = await connectForBoth();
    await create({ connection: id, repository: SITE, name: "@acme/site" });
    npm.requests.length = 0;
    expect(await create({ connection: id, repository: SITE, name: "@acme/site", organization: OTHER_ORGANIZATION })).toEqual({ status: "refused", reason: "the connection doesn't exist" });
    expect(await issue({ connection: id, repository: SITE, name: "@acme/site", token: await idToken({ repository: SITE }), caller: callerOf(SITE, OTHER_ORGANIZATION) })).toEqual({ status: "refused", reason: "the connection doesn't exist" });
    expect(npm.requests).toEqual([]);
  });
});

describe("connection.issue", () => {
  let id: string;
  beforeEach(async () => {
    id = await connectForBoth();
    await create({ connection: id, repository: SITE, name: "@acme/site" });
    await create({ connection: id, repository: DOCS, name: "@acme/docs" });
    npm.requests.length = 0;
  });

  test("gives a job the token npm made for its own package, and no other", async () => {
    const answer = await issue({ connection: id, repository: SITE, name: "@acme/site", token: await idToken({ repository: SITE }) });
    expect(answer).toMatchObject({ status: "issued", variables: { NPM_TOKEN: "publishes-only:@acme/site" } });
    expect(Object.keys(answer.variables)).toEqual(["NPM_TOKEN"]);
    expect(answer.expiresAt).toBeGreaterThan(Date.now());
    expect(npm.requests).toEqual(["POST /-/npm/v1/oidc/token/exchange/package/@acme%2fsite"]);
    const headers = { authorization: `Bearer ${answer.variables.NPM_TOKEN}` };
    const registry = `http://127.0.0.1:${server.port}`;
    expect((await fetch(`${registry}/@acme%2fdocs`, { method: "PUT", headers })).status).toBe(403);
    expect((await fetch(`${registry}/@acme%2fsite`, { method: "PUT", headers })).status).toBe(200);
  });

  test("refuses a job another repository's package, whatever it was granted, before npm is asked", async () => {
    expect(await issue({ connection: id, repository: SITE, name: "@acme/docs", token: await idToken({ repository: SITE }) })).toMatchObject({ status: "refused", reason: expect.stringContaining("another code repository") });
    expect(npm.requests).toEqual([]);
  });

  test("refuses a caller that isn't the job's own repository", async () => {
    expect(await issue({ connection: id, repository: SITE, name: "@acme/site", token: await idToken({ repository: SITE }), caller: callerOf(DOCS) })).toMatchObject({ status: "refused" });
    expect(npm.requests).toEqual([]);
  });

  test.each([
    { name: "no token", token: async () => null },
    { name: "a token GitHub didn't sign", token: () => idToken({ repository: SITE, key: forgingKey }) },
    { name: "another repository's", token: () => idToken({ repository: DOCS }) },
    { name: "another environment's", token: () => idToken({ repository: SITE, environment: "staging" }) },
    { name: "another workflow's", token: () => idToken({ repository: SITE, workflow: "other.yml" }) },
    { name: "one for another audience", token: () => idToken({ repository: SITE, audience: "https://api.jive.sh" }) },
    { name: "an expired one", token: () => idToken({ repository: SITE, expiresIn: -300 }) },
    { name: "text that is no token", token: async () => "not-a-token" },
  ])("refuses $name, before npm is asked, without repeating it", async ({ token }) => {
    const sent = await token();
    const answer = await issue({ connection: id, repository: SITE, name: "@acme/site", token: sent });
    expect(answer).toMatchObject({ status: "refused" });
    if (sent !== null) expect(JSON.stringify(answer)).not.toContain(sent);
    expect(npm.requests).toEqual([]);
  });

  test.each([
    { name: "a build job", change: { step: "build" } },
    { name: "a context job", change: { step: "context" } },
    { name: "a job in no environment", change: { environment: null } },
    { name: "a grant to administer", change: { permission: "administer" } },
    { name: "every package at once", change: { name: "*" } },
  ])("refuses $name", async ({ change }) => {
    expect(await issue({ connection: id, repository: SITE, name: "@acme/site", token: await idToken({ repository: SITE }), ...change })).toMatchObject({ status: "refused" });
    expect(npm.requests).toEqual([]);
  });

  test("refuses a job with no grant on the package", async () => {
    await t.mutation(mutation("connection:allow"), { connection: id, organization: ORGANIZATION, holder: "repository:site", grants: [] });
    expect(await issue({ connection: id, repository: SITE, name: "@acme/site", token: await idToken({ repository: SITE }) })).toMatchObject({ status: "refused", reason: expect.stringContaining("has no grant") });
    expect(npm.requests).toEqual([]);
  });

  test("is unavailable, never the organization's token, for a package npm has no publisher of for this job", async () => {
    npm.packages.set("@acme/site", { maintainers: ["acme-bot"], trust: [] });
    const answer = await issue({ connection: id, repository: SITE, name: "@acme/site", token: await idToken({ repository: SITE }) });
    expect(answer).toMatchObject({ status: "unavailable" });
    expect(JSON.stringify(answer)).not.toContain(ORGANIZATION_TOKEN);
  });

  test("is unavailable for a package no repository provisioned, before npm is asked", async () => {
    expect(await issue({ connection: id, repository: SITE, name: "@acme/unprovisioned", token: await idToken({ repository: SITE }) })).toMatchObject({ status: "unavailable" });
    expect(npm.requests).toEqual([]);
  });

  test("refuses a job with no verified identity even for an unprovisioned package", async () => {
    for (const token of [null, await idToken({ repository: SITE, key: forgingKey })]) {
      expect(await issue({ connection: id, repository: SITE, name: "@acme/unprovisioned", token })).toMatchObject({ status: "refused" });
    }
    expect(npm.requests).toEqual([]);
  });

  test("never answers the organization's token, whatever is asked", async () => {
    const answers = await Promise.all([
      issue({ connection: id, repository: SITE, name: "@acme/site", token: await idToken({ repository: SITE }) }),
      issue({ connection: id, repository: SITE, name: "@acme/docs", token: await idToken({ repository: SITE }) }),
      t.query(query("connection:status"), { connection: id, organization: ORGANIZATION }),
      t.action(action("packages:get"), { connection: id, caller: callerOf(SITE), id: "@acme/site" }),
    ]);
    expect(JSON.stringify(answers)).not.toContain(ORGANIZATION_TOKEN);
  });
});

describe("the connection", () => {
  test("refuses an immutable-id grant npm cannot compare, before asking npm", async () => {
    const id = await connectForBoth();
    await create({ connection: id, repository: SITE, name: "@acme/site" });
    await t.mutation(mutation("connection:allow"), { connection: id, organization: ORGANIZATION, holder: "repository:site", grants: [{ resourceType: "package", instance: "@acme/site", permission: "publish", immutableId: "former-package" }] });
    npm.requests.length = 0;
    expect(await t.action(action("packages:get"), { connection: id, caller: callerOf(SITE), id: "@acme/site" })).toEqual({ status: "missing" });
    expect(await issue({ connection: id, repository: SITE, name: "@acme/site", token: await idToken({ repository: SITE }) })).toMatchObject({ status: "refused" });
    expect(npm.requests).toEqual([]);
  });

  test("refuses registry metadata that echoes the sealed account token", async () => {
    const id = await connectForBoth();
    npm.packages.set("@acme/site", { maintainers: ["acme-bot"], trust: [{ id: "trust-1", type: "github", claims: { repository: "acme/site", workflow_ref: { file: ORGANIZATION_TOKEN }, environment: "latest" } }] });
    const answer = await t.action(action("packages:get"), { connection: id, caller: callerOf(SITE), id: "@acme/site" });
    expect(answer).toMatchObject({ status: "refused" });
    expect(JSON.stringify(answer)).not.toContain(ORGANIZATION_TOKEN);
  });

  test("stores the token sealed", async () => {
    await connect();
    expect(JSON.stringify(await t.run(async (ctx) => await ctx.db.query("connections").collect()))).not.toContain(ORGANIZATION_TOKEN);
  });

  test("ends a token Jive made for it", async () => {
    expect(await t.action(action("connection:disconnect"), { connection: await connect({ endable: true }), organization: ORGANIZATION })).toEqual({ status: "disconnected" });
    expect(npm.endedTokens).toEqual([ORGANIZATION_TOKEN]);
  });

  test("leaves alone a token the organization's pipelines also use", async () => {
    expect(await t.action(action("connection:disconnect"), { connection: await connect({ endable: false }), organization: ORGANIZATION })).toEqual({ status: "disconnected" });
    expect(npm.endedTokens).toEqual([]);
  });

  test("refuses a token npm doesn't know", async () => {
    const answer = await connectSession({ token: "unknown-npm-token" });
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
    const answer = await t.query(query("connection:request"), { requested });
    expect(answer).toMatchObject({ status: "ready", request: { scopes: [], parameters: {} } });
    expect(answer.warning).toContain("acts as your npm account");
  });

  test("a browser sign-in serves exactly the types its person checked", async () => {
    const owner = "acme-owner";
    const started = await t.action(action("deviceSignIn:start"), { owner, organization: ORGANIZATION, requested: [PACKAGES] });
    expect(started).toMatchObject({ status: "started", verificationUrlComplete: "https://www.npmjs.com/login?next=/login/cli/1" });
    // npm's login asks to be polled no sooner than every five seconds: the test moves that moment to now.
    await t.run(async (ctx) => {
      const row = (await ctx.db.query("deviceSignIns").collect())[0]!;
      if (row.state.status === "waiting") await ctx.db.patch(row._id, { state: { ...row.state, pollAt: 0 } });
    });
    const polled = await t.action(action("deviceSignIn:poll"), {
      owner, requestId: started.requestId, organization: ORGANIZATION, uses: [{ organization: ORGANIZATION, reach: ["*"] }],
    });
    expect(polled).toMatchObject({ status: "connected", account: "acme-bot" });
    const connections = await t.query(query("connection:forOrganization"), { organization: ORGANIZATION });
    expect(connections.map(({ resources }: { resources: unknown }) => resources)).toEqual([[PACKAGES]]);
  });

  test("refuses a type npm's connector doesn't offer before npm is asked", async () => {
    const started = await t.action(action("deviceSignIn:start"), {
      owner: "acme-owner", organization: ORGANIZATION, requested: [{ provider: "package-registry", resourceType: "repository" }],
    });
    expect(started).toMatchObject({ status: "refused" });
    expect(npm.requests).toEqual([]);
  });

  test("a token that isn't a browser session covers no type, so it is refused and left at npm", async () => {
    const answer = await t.action(action("connection:connect"), {
      organization: ORGANIZATION, reach: ["*"], requested: [PACKAGES], blob: npmBlob({ token: ORGANIZATION_TOKEN, endable: false }),
    });
    expect(answer).toMatchObject({ status: "refused" });
    expect(JSON.stringify(answer)).toContain("doesn't cover");
    expect(npm.endedTokens).toEqual([]);
    expect(await t.query(query("connection:forOrganization"), { organization: ORGANIZATION })).toEqual([]);
  });

  test("a connection stored before types could be checked keeps serving both", async () => {
    await t.run(async (ctx) => {
      await ctx.db.insert("connections", {
        organization: ORGANIZATION, system: "npm", account: { id: "acme-bot", name: "acme-bot" }, reach: ["*"],
        sealed: "sealed-before-0.10.0", keyVersion: 1, expiresAt: null, refreshable: false, refreshLockedUntil: 0, connectedAt: 0,
      });
    });
    const connections = await t.query(query("connection:forOrganization"), { organization: ORGANIZATION });
    expect(connections.map(({ resources }: { resources: unknown }) => resources)).toEqual([[ORGANIZATIONS, PACKAGES]]);
  });
});
