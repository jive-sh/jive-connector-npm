import { afterAll, beforeAll, beforeEach, describe, expect, test } from "bun:test";
import { verify as verifySignature } from "node:crypto";
import { convexTest, type TestConvex } from "convex-test";
import { actionGeneric, createFunctionHandle, makeFunctionReference } from "convex/server";
import { v } from "convex/values";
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
import { fromBase64Url, NPM_RP_ID, toBase64Url } from "../src/npmSecurityKey";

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
const refusalNaming = (criteria: string, deprecate: string) => [
  "You can no longer unpublish this package.", criteria, "",
  "Please deprecate it instead:", `npm deprecate -f '${deprecate}' "this package has been deprecated"`,
  "To learn more about our unpublish policies, see https://www.npmjs.com/policies/unpublish",
].join("\n");
const DEPENDENTS_REFUSAL = refusalNaming("Failed criteria: \nhas dependent packages in the registry", "my-lib@1.4.0");
const DOWNLOADS_REFUSAL = refusalNaming("Failed criteria:\nhas dependent packages in the registry, has too many downloads", "ccxt@1.40.26");
const OWNERS_REFUSAL = refusalNaming("Failed criteria:\nhas more than 1 maintainer", "@doubleloop-io/oxlint-plugin-effect@0.1.0-rc.0");

interface FakePackage {
  readonly maintainers: ReadonlyArray<string>;
  readonly trust: Array<{ readonly id: string; readonly type: string; readonly claims: { readonly repository: string; readonly workflow_ref: { readonly file: string }; readonly environment?: string } }>;
  readonly versions?: ReadonlyArray<string>;
  /** When the package was unpublished: npm then keeps only a stub of its document. */
  readonly unpublishedAt?: string;
}

const npm = {
  packages: new Map<string, FakePackage>(),
  requests: [] as Array<string>,
  /** Each request that carried a one-time result, with the result it carried. */
  oneTimePasswords: [] as Array<string>,
  endedTokens: [] as Array<string>,
  /** npm answers every write with its security-key page. */
  guarded: false,
  /** Runs while npm handles the registration of a publisher. */
  onAddPublisher: async () => {},
  /** Whether unpublishing asks for npm's security key, and the one-time result npm gives once its page is approved. */
  unpublishSecondFactor: { kind: "none" } as { readonly kind: "none" } | { readonly kind: "waiting" } | { readonly kind: "approved"; readonly otp: string },
  /** npm's refusal of unpublishing each package, by name; a package with none is unpublished. */
  unpublishRefusals: new Map<string, string>(),
};

let server: ReturnType<typeof Bun.serve>;
let signingKey: CryptoKey;
let forgingKey: CryptoKey;
let t: TestConvex<typeof schema>;

/** The package's name in a path as npm reads it: case-sensitive. */
const packageIn = (segment: string) => decodeURIComponent(segment);
const guarded = () => Response.json({ authUrl: SECURITY_KEY_PAGE, doneUrl: "https://registry.npmjs.org/-/v1/done?authId=1" }, { status: 401 });

/** The package's document, as npm answers a full read and a read of its primary (`?write=true`) alike. */
const documentOf = (name: string, found: FakePackage) => found.unpublishedAt !== undefined
  // npm's stub of a package unpublished before (tinyphp-bootstrap, read 2026-12-10): no versions and no maintainers.
  ? { _id: name, name, _rev: REVISION, time: { created: "2026-11-01T00:00:00.000Z", modified: found.unpublishedAt, unpublished: { time: found.unpublishedAt, versions: found.versions ?? [] } } }
  : { _id: name, _rev: REVISION, name, maintainers: found.maintainers.map((one) => ({ name: one })),
    versions: Object.fromEntries((found.versions ?? []).map((version) => [version, { name, version }])) };

/** npm's answer to libnpmpublish's DELETE of a package's revision. npm's CLI ignores the body of a success, so none is sent. */
function unpublish(input: { readonly name: string; readonly revision: string; readonly username: string | undefined; readonly oneTimePassword: string | null }): Response {
  const found = npm.packages.get(input.name);
  if (found === undefined || found.unpublishedAt !== undefined) return new Response("no", { status: 404 });
  if (input.username === undefined) return new Response("no", { status: 401 });
  const secondFactor = npm.unpublishSecondFactor;
  if (secondFactor.kind !== "none" && !(secondFactor.kind === "approved" && input.oneTimePassword === secondFactor.otp)) {
    return Response.json({ authUrl: UNPUBLISH_PAGE, doneUrl: `http://127.0.0.1:${server.port}/-/v1/done?authId=${UNPUBLISH_APPROVAL}` }, { status: 401 });
  }
  if (input.revision !== REVISION) return new Response("no", { status: 409 });
  const refusal = npm.unpublishRefusals.get(input.name);
  if (refusal !== undefined) return Response.json({ error: refusal }, { status: 405 });
  npm.packages.set(input.name, { ...found, unpublishedAt: new Date().toISOString() });
  return new Response(null, { status: 200 });
}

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
      const { pathname, search, searchParams } = new URL(request.url);
      if (pathname === "/github-keys") return Response.json({ keys: [jwk] });
      npm.requests.push(`${request.method} ${pathname}${search}`);
      const oneTimePassword = request.headers.get("npm-otp");
      if (oneTimePassword !== null) npm.oneTimePasswords.push(`${request.method} ${pathname}${search} ${oneTimePassword}`);
      const bearer = (request.headers.get("authorization") ?? "").replace("Bearer ", "");
      const username = USERNAMES.get(bearer);
      if (pathname === "/-/whoami") return username === undefined ? new Response("no", { status: 401 }) : Response.json({ username });
      if (pathname === "/-/v1/login" && request.method === "POST") {
        return Response.json({ loginUrl: "https://www.npmjs.com/login?next=/login/cli/1", doneUrl: `http://127.0.0.1:${server.port}/-/v1/done?sessionId=1` });
      }
      if (pathname === "/-/v1/done" && searchParams.get("authId") === UNPUBLISH_APPROVAL) {
        // As npm-profile's webAuthCheckLogin reads it: 202 while the page waits, then 200 with the one-time result.
        const secondFactor = npm.unpublishSecondFactor;
        return secondFactor.kind === "approved" ? Response.json({ token: secondFactor.otp }) : new Response(null, { status: 202 });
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
      const revision = pathname.match(/^\/([^/]+)\/-rev\/([^/]+)$/);
      if (revision !== null && request.method === "DELETE") {
        return unpublish({ name: packageIn(revision[1]!), revision: decodeURIComponent(revision[2]!), username, oneTimePassword });
      }
      const name = packageIn(pathname.slice(1));
      if (request.method === "PUT") {
        if (bearer.startsWith("publishes-only:")) {
          return name === bearer.slice("publishes-only:".length)
            ? Response.json({ ok: true })
            : new Response("token does not allow this package", { status: 403 });
        }
        if (npm.guarded) return guarded();
        npm.packages.set(name, { maintainers: [username!], trust: [], versions: ["0.0.0"] });
        return Response.json({ ok: true });
      }
      const found = npm.packages.get(name);
      return found === undefined ? new Response("no", { status: 404 }) : Response.json(documentOf(name, found));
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
  npm.oneTimePasswords.length = 0;
  npm.endedTokens.length = 0;
  npm.guarded = false;
  npm.onAddPublisher = async () => {};
  npm.unpublishSecondFactor = { kind: "none" };
  npm.unpublishRefusals.clear();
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

  test("automates npm 2FA on placeholder publish and trusted publisher registration via the internal org signer handle", async () => {
    const passkeyPair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
    const publicKeySpki = Buffer.from(await crypto.subtle.exportKey("spki", passkeyPair.publicKey)).toString("base64");
    const spkiPem = `-----BEGIN PUBLIC KEY-----\n${publicKeySpki}\n-----END PUBLIC KEY-----\n`;
    const credentialId = "org-passkey-auto-1";
    const challenge = toBase64Url(new Uint8Array(16).fill(5));
    let signCalls = 0;
    let approvedAuth = new Set<string>();
    let authCounter = 0;
    const autoPackages = new Map<string, FakePackage>();
    const otpSeen: string[] = [];

    const autoServer = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      async fetch(request) {
        const url = new URL(request.url);
        const otp = request.headers.get("npm-otp");
        if (otp !== null) otpSeen.push(`${request.method} ${url.pathname} ${otp}`);
        if (url.pathname === "/-/whoami") return Response.json({ username: "acme-bot" });
        if (url.pathname.startsWith("/auth/cli/") && request.method === "GET") {
          const authId = url.pathname.slice("/auth/cli/".length);
          const html = `<!doctype html><script>window.__context__ = ${JSON.stringify({
            headerName: "x-spiferack",
            hash: "manifest-auto",
            context: {
              publicKeyCredentialRequestOptions: {
                challenge,
                rpId: NPM_RP_ID,
                allowCredentials: [{ type: "public-key", id: credentialId }],
              },
              csrftoken: "csrf-auto",
              action: `/login/security-key/${authId}`,
              isNewPublishAuthEscalation: true,
            },
          })}</script>`;
          return new Response(html, { headers: { "content-type": "text/html" } });
        }
        if (url.pathname.startsWith("/login/security-key/") && request.method === "POST") {
          const authId = url.pathname.slice("/login/security-key/".length);
          const body = (await request.json()) as {
            webAuthnAssertion?: {
              id?: string;
              response?: { authenticatorData?: string; clientDataJSON?: string; signature?: string };
            };
          };
          const response = body.webAuthnAssertion?.response;
          const authData = fromBase64Url(response?.authenticatorData ?? "");
          const clientData = fromBase64Url(response?.clientDataJSON ?? "");
          const signature = fromBase64Url(response?.signature ?? "");
          if (body.webAuthnAssertion?.id !== credentialId || !authData || !clientData || !signature) {
            return new Response("invalid", { status: 400 });
          }
          const clientHash = new Uint8Array(await crypto.subtle.digest("SHA-256", new Uint8Array(clientData)));
          const signedBytes = new Uint8Array(authData.length + clientHash.length);
          signedBytes.set(authData, 0);
          signedBytes.set(clientHash, authData.length);
          const valid = verifySignature("sha256", signedBytes, { key: spkiPem, dsaEncoding: "der" }, signature);
          if (!valid) return new Response("bad sig", { status: 401 });
          approvedAuth.add(authId);
          return Response.json({ ok: true });
        }
        if (url.pathname === "/-/v1/done") {
          const authId = url.searchParams.get("authId") ?? "";
          return approvedAuth.has(authId) ? Response.json({ token: `otp-${authId}` }) : new Response(null, { status: 202 });
        }
        const trust = url.pathname.match(/^\/-\/package\/([^/]+)\/trust$/);
        if (trust !== null) {
          const name = packageIn(trust[1]!);
          const found = autoPackages.get(name);
          if (found === undefined) return new Response("no", { status: 404 });
          if (request.method === "GET") return Response.json(found.trust);
          if (!otp || !approvedAuth.has(otp.replace(/^otp-/, ""))) {
            const authId = `auth-${++authCounter}`;
            return Response.json({ authUrl: `${url.origin}/auth/cli/${authId}`, doneUrl: `${url.origin}/-/v1/done?authId=${authId}` }, { status: 401 });
          }
          const [config]: Array<any> = await request.json();
          found.trust.push({ id: `trust-${found.trust.length + 1}`, type: config.type, claims: config.claims });
          return Response.json([config]);
        }
        const name = packageIn(url.pathname.slice(1));
        if (request.method === "PUT") {
          if (!otp || !approvedAuth.has(otp.replace(/^otp-/, ""))) {
            const authId = `auth-${++authCounter}`;
            return Response.json({ authUrl: `${url.origin}/auth/cli/${authId}`, doneUrl: `${url.origin}/-/v1/done?authId=${authId}` }, { status: 401 });
          }
          autoPackages.set(name, { maintainers: ["acme-bot"], trust: [], versions: ["0.0.0"] });
          return Response.json({ ok: true });
        }
        const found = autoPackages.get(name);
        return found === undefined ? new Response("no", { status: 404 }) : Response.json(documentOf(name, found));
      },
    });

    const keysModule = {
      signPasskeyInternal: actionGeneric({
        args: { rpId: v.string(), credentialId: v.optional(v.string()), signedBytes: v.bytes() },
        returns: v.object({ credentialId: v.string(), publicKeySpki: v.string(), signature: v.bytes() }),
        handler: async (_ctx, args) => {
          signCalls++;
          expect(args.rpId).toBe(NPM_RP_ID);
          const signature = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, passkeyPair.privateKey, args.signedBytes);
          return { credentialId, publicKeySpki, signature };
        },
      }),
      makeHandle: actionGeneric({
        args: {},
        handler: async () => await createFunctionHandle(makeFunctionReference<"action">("keys:signPasskeyInternal")),
      }),
    };

    const prevRegistry = process.env.NPM_REGISTRY_URL;
    try {
      process.env.NPM_REGISTRY_URL = autoServer.url.origin;
      const autoTest = convexTest(schema, { ...modules, "/convex/keys.ts": async () => keysModule });
      const connected = await autoTest.action(action("connection:connect"), {
        organization: ORGANIZATION,
        reach: ["*"],
        requested: [...EVERY_RESOURCE_TYPE],
        blob: sessionBlob({ token: ORGANIZATION_TOKEN, endable: false }),
      });
      expect(connected).toMatchObject({ status: "connected" });
      await autoTest.mutation(mutation("connection:allow"), {
        connection: connected.connection,
        organization: ORGANIZATION,
        holder: `repository:${SITE.id}`,
        grants: [everyPackage("publish")],
      });

      const handle = await autoTest.action(action("keys:makeHandle"), {});
      await autoTest.mutation(mutation("passkeyReference:configureSigner"), {
        organization: ORGANIZATION,
        signerHandle: handle,
      });

      const result = await autoTest.action(action("packages:create"), {
        connection: connected.connection,
        caller: callerOf(SITE),
        spec: { name: "@acme/auto", access: "public", publishers: publishersOf(SITE) },
      });
      expect(result).toMatchObject({ status: "ready", resource: { id: "@acme/auto", publishers: [{ status: "unvalidated" }] } });
      expect(signCalls).toBe(2);
      expect(otpSeen).toEqual([
        "PUT /@acme%2fauto otp-auth-1",
        "POST /-/package/@acme%2fauto/trust otp-auth-2",
      ]);
      expect(autoPackages.get("@acme/auto")?.trust).toHaveLength(1);
    } finally {
      if (prevRegistry === undefined) delete process.env.NPM_REGISTRY_URL;
      else process.env.NPM_REGISTRY_URL = prevRegistry;
      autoServer.stop(true);
    }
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

describe("packages.remove", () => {
  let id: string;
  beforeEach(async () => {
    id = await connectForBoth();
    expect(await create({ connection: id, repository: SITE, name: "@acme/site" })).toMatchObject({ status: "ready" });
    npm.requests.length = 0;
  });

  const remove = (repository: Repository) => t.action(action("packages:remove"), { connection: id, caller: callerOf(repository), id: "@acme/site" });
  const unpublished = () => npm.packages.get("@acme/site")?.unpublishedAt !== undefined;
  const claims = () => t.run(async (ctx) => await ctx.db.query("provisioningClaims").collect());
  const READ = "GET /@acme%2fsite?write=true";
  const DELETE = `DELETE /@acme%2fsite/-rev/${REVISION}`;

  test("deletes the revision npm's primary holds, which unpublishes every version, and forgets the package", async () => {
    expect(await remove(SITE)).toEqual({ status: "removed" });
    expect(npm.requests).toEqual([READ, DELETE]);
    expect(npm.oneTimePasswords).toEqual([]);
    expect(unpublished()).toBe(true);
    expect(await rows()).toEqual([]);
    expect(await t.query(query("resource:packagesOfCodeRepositories"), { codeRepositoryIds: [SITE.id] })).toEqual([]);
    expect(await claims()).toEqual([]);
  });

  test("answers missing for a package npm marks unpublished, deleting nothing, and forgets its binding", async () => {
    npm.packages.set("@acme/site", { ...npm.packages.get("@acme/site")!, unpublishedAt: "2026-11-05T14:02:58.233Z" });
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
    npm.requests.length = 0;
    expect(await remove(SITE)).toEqual(page);
    expect(npm.requests).toEqual([`GET /-/v1/done?authId=${UNPUBLISH_APPROVAL}`]);
    expect(unpublished()).toBe(false);
    npm.unpublishSecondFactor = { kind: "approved", otp: ONE_TIME_RESULT };
    npm.requests.length = 0;
    expect(await remove(SITE)).toEqual({ status: "removed" });
    expect(npm.requests).toEqual([`GET /-/v1/done?authId=${UNPUBLISH_APPROVAL}`, READ, DELETE]);
    // As npm's CLI retries: both requests carry the one-time result, and no request before the approval did.
    expect(npm.oneTimePasswords).toEqual([`${READ} ${ONE_TIME_RESULT}`, `${DELETE} ${ONE_TIME_RESULT}`]);
    expect(unpublished()).toBe(true);
    expect(await t.run(async (ctx) => await ctx.db.query("passkeyApprovals").collect())).toEqual([]);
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
    expect(await rows()).toMatchObject([{ packageName: "@acme/site", codeRepositoryId: "site" }]);
    expect(await claims()).toEqual([]);
    // The caller may try again: once npm's condition no longer holds, the same removal goes through.
    npm.unpublishRefusals.delete("@acme/site");
    expect(await remove(SITE)).toEqual({ status: "removed" });
  });

  test("refuses a caller with no grant to administer the package, before npm is asked", async () => {
    await t.mutation(mutation("connection:allow"), { connection: id, organization: ORGANIZATION, holder: "repository:site", grants: [everyPackage("publish")] });
    expect(await remove(SITE)).toEqual({ status: "refused", reason: expect.stringContaining(`has no grant of "administer" on the package "@acme/site"`) });
    expect(npm.requests).toEqual([]);
    expect(unpublished()).toBe(false);
  });

  test("refuses a repository the package isn't bound to, though it may administer every package, before npm is asked", async () => {
    expect(await remove(DOCS)).toEqual({ status: "refused", reason: "@acme/site is provisioned for another code repository" });
    expect(npm.requests).toEqual([]);
    expect(unpublished()).toBe(false);
    expect(await rows()).toMatchObject([{ packageName: "@acme/site", codeRepositoryId: "site" }]);
  });

  test("refuses while another call holds the package's claim, before npm is asked", async () => {
    await t.run(async (ctx) => { await ctx.db.insert("provisioningClaims", { packageName: "@acme/site", holder: "other-job", expiresAt: Date.now() + 60_000 }); });
    expect(await remove(SITE)).toEqual({ status: "refused", reason: "another call is changing @acme/site; remove it again in 10 seconds" });
    expect(npm.requests).toEqual([]);
    expect(unpublished()).toBe(false);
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

describe("passkeyReference setup metadata and verification tracking", () => {
  test("returns validated npm TFA deep links and tracks signer configuration and per-connection verification", async () => {
    const firstConn = await connect({ token: ORGANIZATION_TOKEN });
    const secondConn = await t.run(({ db }) =>
      db.insert("connections", {
        organization: ORGANIZATION,
        system: "npm",
        account: { id: "other-bot", name: "other-bot" },
        reach: ["*"],
        sealed: "unused",
        keyVersion: 1,
        expiresAt: null,
        refreshable: false,
        refreshLockedUntil: 0,
        connectedAt: Date.now(),
      }),
    );

    expect(await t.query(query("passkeyReference:setupStatus"), { organization: ORGANIZATION, connection: firstConn })).toEqual({
      status: "ready",
      connection: firstConn,
      account: "acme-bot",
      rpId: "www.npmjs.com",
      tfaSetupUrl: "https://www.npmjs.com/settings/acme-bot/tfa",
      instructions: `Click Add Security Key and choose Jive (${ORGANIZATION})`,
      signerConfigured: false,
      passkeyId: null,
      verified: false,
      verifiedAt: null,
    });

    await expect(
      t.mutation(mutation("passkeyReference:configureSigner"), { organization: ORGANIZATION, signerHandle: "https://not-a-handle" }),
    ).rejects.toThrow("function://");

    await t.mutation(mutation("passkeyReference:configureSigner"), {
      organization: ORGANIZATION,
      signerHandle: "function://;keys.js:signPasskeyInternal",
    });

    const marked = await t.mutation(mutation("passkeyReference:markVerified"), {
      organization: ORGANIZATION,
      connection: firstConn,
      passkeyId: "cred-acme-1",
    });
    expect(marked).toMatchObject({
      status: "verified",
      connection: firstConn,
      account: "acme-bot",
      passkeyId: "cred-acme-1",
    });

    // Foreign organization is refused and cannot read or verify another organization's connection.
    expect(await t.mutation(mutation("passkeyReference:markVerified"), {
      organization: OTHER_ORGANIZATION,
      connection: firstConn,
      passkeyId: "cred-acme-1",
    })).toMatchObject({ status: "refused" });
    expect(await t.query(query("passkeyReference:setupStatus"), { organization: OTHER_ORGANIZATION, connection: firstConn })).toEqual({
      status: "missing",
    });

    const statuses = await t.query(query("passkeyReference:setupStatuses"), { organization: ORGANIZATION });
    expect(statuses).toHaveLength(2);
    expect(statuses.find((s: { connection: string }) => s.connection === firstConn)).toMatchObject({
      account: "acme-bot",
      tfaSetupUrl: "https://www.npmjs.com/settings/acme-bot/tfa",
      signerConfigured: true,
      passkeyId: "cred-acme-1",
      verified: true,
    });
    expect(statuses.find((s: { connection: string }) => s.connection === secondConn)).toMatchObject({
      account: "other-bot",
      tfaSetupUrl: "https://www.npmjs.com/settings/other-bot/tfa",
      signerConfigured: true,
      verified: false,
      verifiedAt: null,
    });

    // Clearing the signer handle keeps verification state intact.
    await t.mutation(mutation("passkeyReference:configureSigner"), { organization: ORGANIZATION, signerHandle: null });
    expect(await t.query(query("passkeyReference:setupStatus"), { organization: ORGANIZATION, connection: firstConn })).toMatchObject({
      status: "ready",
      signerConfigured: false,
      verified: true,
      passkeyId: "cred-acme-1",
    });
  });
});

test("connection.schema exposes the package-registry provider and organization and package resource types", async () => {
  const providers = await t.query(query("connection:schema"), {});
  expect(
    providers.map((entry: { readonly provider: string; readonly resourceTypes: ReadonlyArray<{ readonly name: string; readonly module: string }> }) => ({
      provider: entry.provider,
      resourceTypes: entry.resourceTypes.map(({ name, module }) => ({ name, module })),
    })),
  ).toEqual([
    {
      provider: "package-registry",
      resourceTypes: [
        { name: "organization", module: "organizations" },
        { name: "package", module: "packages" },
      ],
    },
  ]);
});
