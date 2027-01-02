import { afterAll, beforeAll, beforeEach, describe, expect, test } from "bun:test";
import { convexTest, type TestConvex } from "convex-test";
import { makeFunctionReference } from "convex/server";
import { Effect, Option, Schema } from "effect";
import { DEFAULT_CONNECTION_OPTION_ID, runConnectorConformance, type ConformanceAccountKind, type ConnectorConformanceSpec } from "jive-abstract-connector";
import { exportJWK, generateKeyPair, SignJWT } from "jose";
import { npmBlob } from "../src/blob";
import * as connectionModule from "../src/component/connection";
import * as deviceSignIn from "../src/component/deviceSignIn";
import { EVERY_RESOURCE_TYPE, NPM_SESSION_MINUTES } from "../src/component/npm/credential";
import * as organizations from "../src/component/organizations";
import * as packages from "../src/component/packages";
import * as passkeyReference from "../src/component/passkeyReference";
import * as resource from "../src/component/resource";
import schema from "../src/component/schema";
import { NPM_RP_ID } from "../src/npmSecurityKey";
import { connectionKey, NO_END } from "./environment";
import { at, bearerOf, between, bodyOf, empty, headerOf, json, segmentsOf } from "./json";
import { Approvals, asking, html, makePasskey, pageWith, withNpmSite, type Passkey } from "./passkey";

/**
 * End-to-end provider-contract tests for `jive-connector-npm` over real loopback HTTP:
 * - Full user flow: deviceSignIn -> completeSetupStep (org passkey) -> packages.setup -> packages.update -> packages.remove -> connection.issue -> disconnect
 * - Granular token 403 refusal (`TRUST_REFUSED_TOKEN`) and legacy token disconnect/refusal handling
 * - Cloudflare Managed Challenge (`403 / cf-mitigated: challenge`, `503`, `Just a moment`, POST 403 / `errorCount: 1`) fallback across setup, update, remove, and passkey proof
 * - Pending human passkeyApproval resume across packages.setup and packages.update
 * - Unpublish 409 conflict, 404 delete race, error truncation/sanitization, and organizations CRUD
 */

const ORGANIZATION = "acme-org";
const REPO = { id: "4242", owner: "acme", name: "widget" };
const REPO_REF = {
  provider: "git-host",
  resourceType: "repository",
  id: `${REPO.owner}/${REPO.name}`,
  system: "github",
  parts: { organization: REPO.owner, name: REPO.name },
  immutableId: REPO.id,
};
const SESSION_TOKEN = "npm_browser_session_e2e_token_123456";
const LEGACY_TOKEN = "npm_legacy_granular_token_654321";
const REVISION = "3-a1b2c3d4e5f60718293a4b5c6d7e8f90";

type Args = Readonly<Record<string, unknown>>;

const Publisher = Schema.Struct({
  type: Schema.String,
  claims: Schema.Struct({ repository: Schema.String, workflow_ref: Schema.Struct({ file: Schema.String }), environment: Schema.String }),
});

interface PkgState {
  readonly maintainers: ReadonlyArray<string>;
  readonly trust: Array<typeof Publisher.Type & { readonly id: string }>;
  access: "public" | "private";
  revision: string;
}

interface MockNpmState {
  loginPolls: number;
  sessionToken: string;
  maybeListOverride: Option.Option<{ readonly respond: () => Response; readonly expectedReason: string }>;
  packages: Map<string, PkgState>;
  orgs: Set<string>;
  requests: Array<string>;
  endedLegacyTokens: Array<string>;
  endedWebSessions: Array<string>;
  legacyEndStatus: number;
  requirePasskey: boolean;
  trustForbidden403: boolean;
  maybeDeleteOverrideStatus: Option.Option<number>;
  maybeGetSecurityPageOverride: Option.Option<() => Response>;
  maybePostSecurityPageOverride: Option.Option<() => Response>;
  maybeDoneOverride: Option.Option<() => Response>;
  maybeEveryAuthCall: Option.Option<() => Response>;
  maybeErrorBodyOverride: Option.Option<() => Response>;
}

const freshState = (): MockNpmState => ({
  loginPolls: 0,
  sessionToken: SESSION_TOKEN,
  maybeListOverride: Option.none(),
  packages: new Map([
    [
      "@acme/existing",
      {
        maintainers: ["acme-bot"],
        trust: [],
        access: "public",
        revision: REVISION,
      },
    ],
  ]),
  orgs: new Set(["acme"]),
  requests: [],
  endedLegacyTokens: [],
  endedWebSessions: [],
  legacyEndStatus: 204,
  requirePasskey: true,
  trustForbidden403: false,
  maybeDeleteOverrideStatus: Option.none(),
  maybeGetSecurityPageOverride: Option.none(),
  maybePostSecurityPageOverride: Option.none(),
  maybeDoneOverride: Option.none(),
  maybeEveryAuthCall: Option.none(),
  maybeErrorBodyOverride: Option.none(),
});

let state: MockNpmState = freshState();
let passkey: Passkey;
let approvals: Approvals;
let server: ReturnType<typeof serve>;
let jwk: Readonly<Record<string, unknown>>;
let signingKey: CryptoKey;
let t: TestConvex<typeof schema>;

const serve = () =>
  Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    async fetch(request) {
      const url = new URL(request.url);
      const { pathname, origin, search } = url;
      state.requests.push(`${request.method} ${pathname}${search}`);
      if (pathname === "/github-keys") return json({ keys: [jwk] });
      const body = await request.text();
      const maybeOtp = headerOf(request, "npm-otp");

      // WebAuthn security-key ceremony routes on www.npmjs.com (rerouted to loopback via withNpmSite)
      if (request.method === "GET" && pathname.startsWith("/auth/cli/")) {
        if (Option.isSome(state.maybeGetSecurityPageOverride)) return state.maybeGetSecurityPageOverride.value();
        const maybeAnswered = await approvals.answer(request.method, url, body);
        if (Option.isSome(maybeAnswered)) return maybeAnswered.value;
      }
      if (request.method === "POST" && pathname.startsWith("/login/security-key/")) {
        if (Option.isSome(state.maybePostSecurityPageOverride)) return state.maybePostSecurityPageOverride.value();
        const maybeAnswered = await approvals.answer(request.method, url, body);
        if (Option.isSome(maybeAnswered)) return maybeAnswered.value;
      }
      if (pathname === "/-/v1/done" && url.searchParams.has("authId")) {
        if (Option.isSome(state.maybeDoneOverride)) return state.maybeDoneOverride.value();
        const maybeAnswered = await approvals.answer(request.method, url, body);
        if (Option.isSome(maybeAnswered)) return maybeAnswered.value;
      }

      // Browser device login endpoints
      if (request.method === "POST" && pathname === "/-/v1/login") {
        state.loginPolls = 0;
        return json({ loginUrl: "https://www.npmjs.com/login?next=/login/cli/e2e", doneUrl: `${origin}/-/v1/done?sessionId=e2e` });
      }
      if (request.method === "GET" && pathname === "/-/v1/done" && url.searchParams.has("sessionId", "e2e")) {
        state.loginPolls += 1;
        return state.loginPolls === 1 ? empty(202, { "retry-after": "5" }) : json({ token: state.sessionToken });
      }

      // Token revocation endpoints
      const maybeLegacyEnd = between(pathname, "/-/npm/v1/tokens/token/", "");
      if (request.method === "DELETE" && Option.isSome(maybeLegacyEnd)) {
        state.endedLegacyTokens.push(decodeURIComponent(maybeLegacyEnd.value));
        return empty(state.legacyEndStatus);
      }
      const maybeWebEnd = between(pathname, "/-/user/token/", "");
      if (request.method === "DELETE" && Option.isSome(maybeWebEnd)) {
        if (request.headers.get("authorization") !== `Bearer ${decodeURIComponent(maybeWebEnd.value)}`) return json({ error: "Forbidden" }, 403);
        state.endedWebSessions.push(decodeURIComponent(maybeWebEnd.value));
        return empty(204);
      }

      // OIDC token exchange
      const maybeExchanged = Option.map(between(pathname, "/-/npm/v1/oidc/token/exchange/package/", ""), decodeURIComponent);
      if (request.method === "POST" && Option.isSome(maybeExchanged)) {
        const maybePkg = Option.fromUndefinedOr(state.packages.get(maybeExchanged.value));
        if (Option.isNone(maybePkg) || maybePkg.value.trust.length === 0) {
          return json({ message: "OIDC token exchange error - unauthorized" }, 401);
        }
        return json({ token_type: "oidc", token: `oidc-pub-token:${maybeExchanged.value}`, expires: new Date(Date.now() + 3_600_000).toISOString() }, 201);
      }

      // Public packument read (no auth required for GET /<pkg> without ?write=true)
      const segments = segmentsOf(pathname);
      if (request.method === "GET" && segments.length === 1 && !url.searchParams.has("write", "true")) {
        const pkgName = at(segments, 0);
        const maybePkg = Option.fromUndefinedOr(state.packages.get(pkgName));
        if (Option.isNone(maybePkg)) return json({ error: "Not found" }, 404);
        return json({
          _id: pkgName,
          _rev: maybePkg.value.revision,
          name: pkgName,
          maintainers: maybePkg.value.maintainers.map((name) => ({ name })),
          versions: { "0.0.0": { name: pkgName, version: "0.0.0" } },
        });
      }

      // Authenticated registry routes
      if (Option.isSome(state.maybeEveryAuthCall)) return state.maybeEveryAuthCall.value();
      const maybeBearer = bearerOf(request);
      if (!Option.contains(maybeBearer, state.sessionToken) && !Option.contains(maybeBearer, LEGACY_TOKEN)) {
        return json({ error: "Unauthorized" }, 401);
      }
      if (Option.isSome(state.maybeErrorBodyOverride)) return state.maybeErrorBodyOverride.value();

      if (pathname === "/-/whoami") return json({ username: "acme-bot" });
      if (request.method === "GET" && pathname === "/-/org/acme/package") {
        if (request.headers.get("authorization") !== `Bearer ${state.sessionToken}`) return json({ error: "Unauthorized" }, 401);
        if (Option.isSome(state.maybeListOverride)) return state.maybeListOverride.value.respond();
        return json(Object.fromEntries([...state.packages.keys()].map((name) => [name, "write"])));
      }
      if (pathname === "/-/user/acme-bot/package") {
        return json(Object.fromEntries([...state.packages.keys()].map((name) => [name, "write"])));
      }
      if (pathname.startsWith("/-/org/") && segments.length === 4 && at(segments, 3) === "user") {
        return state.orgs.has(at(segments, 2)) ? json({ "acme-bot": "owner" }) : json({ error: "Not found" }, 404);
      }
      if (pathname.startsWith("/-/package/") && at(segments, 3) === "visibility") {
        const pkgName = at(segments, 2);
        const access = Option.match(Option.fromUndefinedOr(state.packages.get(pkgName)), {
          onNone: () => "public",
          onSome: (pkg) => pkg.access,
        });
        return json({ [pkgName]: access });
      }
      if (pathname.startsWith("/-/package/") && at(segments, 3) === "access" && request.method === "POST") {
        const pkgName = at(segments, 2);
        const maybePkg = Option.fromUndefinedOr(state.packages.get(pkgName));
        if (Option.isNone(maybePkg)) return json({ error: "Not found" }, 404);
        if (state.requirePasskey && !approvals.admits(maybeOtp)) return approvals.challenge(origin);
        const { access } = bodyOf(Schema.Struct({ access: Schema.Literals(["public", "private"]) }), body);
        maybePkg.value.access = access;
        return json({ ok: true });
      }
      if (pathname.startsWith("/-/package/") && at(segments, 3) === "trust") {
        if (state.trustForbidden403) return json({ error: "Forbidden: granular token bypasses 2FA" }, 403);
        const pkgName = at(segments, 2);
        const maybePkg = Option.fromUndefinedOr(state.packages.get(pkgName));
        if (Option.isNone(maybePkg)) return json({ error: "Not found" }, 404);
        if (request.method === "GET") {
          // provePasskey triggers GET /-/package/<pkg>/trust on @acme/existing expecting 2FA challenge when requirePasskey is true and no prior trust listed
          if (state.requirePasskey && pkgName === "@acme/existing" && !approvals.admits(maybeOtp)) {
            return approvals.challenge(origin);
          }
          return json(maybePkg.value.trust);
        }
        if (state.requirePasskey && !approvals.admits(maybeOtp)) return approvals.challenge(origin);
        if (request.method === "DELETE") {
          const id = at(segments, 4);
          maybePkg.value.trust.splice(0, maybePkg.value.trust.length, ...maybePkg.value.trust.filter((entry) => entry.id !== id));
          return empty(204);
        }
        const sent = bodyOf(Schema.Array(Publisher), body);
        for (const entry of sent) {
          maybePkg.value.trust.push({ id: `trust-${maybePkg.value.trust.length + 1}`, ...entry });
        }
        return json(sent);
      }

      // GET /<pkg>?write=true (unpublish revision read)
      if (request.method === "GET" && segments.length === 1 && url.searchParams.has("write", "true")) {
        const pkgName = at(segments, 0);
        const maybePkg = Option.fromUndefinedOr(state.packages.get(pkgName));
        if (Option.isNone(maybePkg)) return json({ error: "Not found" }, 404);
        return json({
          _id: pkgName,
          _rev: maybePkg.value.revision,
          name: pkgName,
          maintainers: maybePkg.value.maintainers.map((name) => ({ name })),
          versions: { "0.0.0": { name: pkgName, version: "0.0.0" } },
        });
      }

      // DELETE /<pkg>/-rev/<rev> (unpublish)
      if (request.method === "DELETE" && segments.length === 3 && at(segments, 1) === "-rev") {
        if (Option.isSome(state.maybeDeleteOverrideStatus)) {
          return json({ error: "document update conflict" }, state.maybeDeleteOverrideStatus.value);
        }
        const pkgName = at(segments, 0);
        const maybePkg = Option.fromUndefinedOr(state.packages.get(pkgName));
        if (Option.isNone(maybePkg)) return json({ error: "Not found" }, 404);
        if (state.requirePasskey && !approvals.admits(maybeOtp)) return approvals.challenge(origin);
        if (at(segments, 2) !== maybePkg.value.revision) return json({ error: "conflict" }, 409);
        state.packages.delete(pkgName);
        return empty(200);
      }

      // PUT /<pkg> (placeholder publish)
      if (request.method === "PUT" && segments.length === 1) {
        if (state.requirePasskey && !approvals.admits(maybeOtp)) return approvals.challenge(origin);
        const pkgName = at(segments, 0);
        state.packages.set(pkgName, { maintainers: ["acme-bot"], trust: [], access: "public", revision: REVISION });
        return json({ ok: true });
      }

      return json({ error: "Not found" }, 404);
    },
  });

const run = (name: string, args: Args): Promise<unknown> => t.action(makeFunctionReference<"action">(name), args);
const write = (name: string, args: Args): Promise<unknown> => t.mutation(makeFunctionReference<"mutation">(name), args);
const read = (name: string, args: Args): Promise<unknown> => t.query(makeFunctionReference<"query">(name), args);

const makeIdToken = () =>
  new SignJWT({
    repository: `${REPO.owner}/${REPO.name}`,
    environment: "latest",
    workflow_ref: `${REPO.owner}/${REPO.name}/.github/workflows/pipeline.yml@refs/heads/main`,
    job_workflow_ref: "jive-sh/jive/.github/workflows/reusable-pipeline.yml@refs/heads/main",
    repository_id: REPO.id,
    repository_owner_id: "77",
    check_run_id: "201",
    run_id: "301",
    run_attempt: "1",
    ref: "refs/heads/main",
    ref_protected: "true",
    event_name: "push",
    runner_environment: "github-hosted",
  })
    .setProtectedHeader({ alg: "RS256", kid: "e2e-key-1" })
    .setIssuer("https://token.actions.githubusercontent.com")
    .setAudience("npm:registry.npmjs.org")
    .setIssuedAt()
    .setExpirationTime(Math.floor(Date.now() / 1000) + 300)
    .sign(signingKey);

const configureSigner = async () => {
  const signer = await run("keys:handle", {});
  await write("connection:configurePasskeySigner", { organization: ORGANIZATION, signer, key: "npm-e2e-key" });
};

const connectViaBrowser = async (): Promise<string> => {
  const started = Schema.decodeUnknownSync(Schema.Struct({ status: Schema.Literal("started"), requestId: Schema.String }))(
    await run("deviceSignIn:start", { owner: "owner-1", organization: ORGANIZATION, requested: EVERY_RESOURCE_TYPE }),
  );
  const advancePoll = () =>
    t.run(async ({ db }) => {
      for (const row of await db.query("deviceSignIns").withIndex("by_creation_time").take(256)) {
        if (row.state.status === "waiting") await db.patch(row._id, { state: { ...row.state, pollAt: 0 } });
      }
    });
  await advancePoll();
  expect(
    await run("deviceSignIn:poll", {
      owner: "owner-1",
      requestId: started.requestId,
      organization: ORGANIZATION,
      uses: [{ organization: ORGANIZATION, reach: ["*"] }],
    }),
  ).toEqual({ status: "pending", pollAfterMs: 5000 });
  await advancePoll();
  const connected = Schema.decodeUnknownSync(
    Schema.Struct({ status: Schema.Literal("connected"), account: Schema.Literal("acme-bot"), connectionId: Schema.String }),
  )(
    await run("deviceSignIn:poll", {
      owner: "owner-1",
      requestId: started.requestId,
      organization: ORGANIZATION,
      uses: [{ organization: ORGANIZATION, reach: ["*"] }],
    }),
  );
  return connected.connectionId;
};

beforeAll(async () => {
  const keys = await generateKeyPair("RS256", { extractable: true });
  signingKey = keys.privateKey;
  jwk = { ...(await exportJWK(keys.publicKey)), kid: "e2e-key-1", alg: "RS256", use: "sig" };
  server = serve();
  process.env["CONNECTION_KEY"] = connectionKey(19);
  process.env["NPM_REGISTRY_URL"] = server.url.origin;
  process.env["GITHUB_ACTIONS_JWKS_URL"] = `${server.url.origin}/github-keys`;
});

afterAll(async () => {
  for (const name of ["CONNECTION_KEY", "NPM_REGISTRY_URL", "GITHUB_ACTIONS_JWKS_URL"]) delete process.env[name];
  await server.stop(true);
});

beforeEach(async () => {
  state = freshState();
  passkey = await makePasskey("org-passkey-e2e");
  approvals = new Approvals(passkey);
  t = convexTest(schema, {
    "/convex/_generated/api.js": async () => ({}),
    "/convex/connection.ts": async () => connectionModule,
    "/convex/deviceSignIn.ts": async () => deviceSignIn,
    "/convex/organizations.ts": async () => organizations,
    "/convex/packages.ts": async () => packages,
    "/convex/passkeyReference.ts": async () => passkeyReference,
    "/convex/resource.ts": async () => resource,
    "/convex/keys.ts": async () => passkey.functions,
  });
});

type AccountCall = Parameters<ConformanceAccountKind["callProtectedResource"]>[0];

const REPLACEMENT_TOKEN = "npm_replacement_session_e2e_token_789012";
const LIST_REQUEST = "GET /-/org/acme/package";

// Browser sign-in always connects the whole account. Use the component's connect action for a narrower reach.
const connectScopedSession = async () => {
  const answer = await run("connection:connect", {
    organization: ORGANIZATION,
    requested: EVERY_RESOURCE_TYPE,
    reach: ["@acme"],
    blob: npmBlob({
      token: state.sessionToken,
      endable: true,
      maybeSessionExpiresAt: Option.some(Date.now() + NPM_SESSION_MINUTES * 60_000),
      maybePasskeyId: Option.none(),
    }),
  });
  return Schema.decodeUnknownSync(Schema.Struct({ status: Schema.Literal("connected"), connection: Schema.String }))(answer).connection;
};

const listPackages = (input: AccountCall, scope = "@acme") => run("packages:list", { ...input, parent: { scope } });

const verifyPackageList = async (input: AccountCall) => {
  const before = state.requests.length;
  const reply = await listPackages(input);
  expect(state.requests.slice(before)).toEqual([LIST_REQUEST]);
  expect(reply).toMatchObject({ status: "listed", resources: [{ id: "@acme/existing", name: "@acme/existing" }] });
  return reply;
};

const injectListReply = (respond: () => Response, expectedReason: string) => async () => {
  state.maybeListOverride = Option.some({ respond, expectedReason });
};

const restoreList = async () => {
  state.maybeListOverride = Option.none();
};

const storedConnections = () => t.run(({ db }) => db.query("connections").withIndex("by_creation_time").take(2));

test.each([
  { kind: "browser sign-in", connect: connectViaBrowser, maybeOutOfReachCall: Option.none() },
  {
    kind: "session restricted to @acme",
    connect: connectScopedSession,
    maybeOutOfReachCall: Option.some((input: AccountCall) => listPackages(input, "@other")),
  },
])("shared connector lifecycle for npm $kind", async ({ kind, connect, maybeOutOfReachCall }) => {
  await withNpmSite(server.url.origin, async () => {
    await configureSigner();
    const spec: ConnectorConformanceSpec = {
      backend: {
        action: t.action.bind(t),
        mutation: t.mutation.bind(t),
        query: t.query.bind(t),
        maybeStoredRows: Option.some(storedConnections),
      },
      httpCallCount: () => state.requests.length,
      secrets: () => [SESSION_TOKEN, REPLACEMENT_TOKEN, "sessionId=e2e"],
      accountKinds: [
        {
          kind,
          method: DEFAULT_CONNECTION_OPTION_ID,
          organization: ORGANIZATION,
          otherOrganization: "other-org",
          requested: EVERY_RESOURCE_TYPE,
          connect,
          maybeSetupStep: Option.some({
            step: "passkey",
            completeArgs: {},
            prepareIncomplete: async () => {
              state.requirePasskey = false;
            },
            prepareComplete: async () => {
              expect(state.requests.map(decodeURIComponent)).toContain("GET /-/package/@acme/existing/trust");
              expect(passkey.asked).toHaveLength(0);
              state.requirePasskey = true;
            },
          }),
          maybeOutOfReachCall,
          callProtectedResource: async (input) => {
            const before = state.requests.length;
            const reply = await listPackages(input);
            if (Option.isSome(state.maybeListOverride)) {
              expect(state.requests.slice(before)).toEqual([LIST_REQUEST]);
              expect(reply).toMatchObject({ status: "refused", reason: expect.stringContaining(state.maybeListOverride.value.expectedReason) });
            }
            return reply;
          },
          verifyAuthorizedCall: verifyPackageList,
          maybeSecretLeakCheck: Option.some({
            // A successful, schema-valid response must still be refused if a package name contains the bearer.
            triggerLeak: injectListReply(() => json({ [`@acme/${SESSION_TOKEN}`]: "write" }), "can't be returned"),
            restore: restoreList,
          }),
          maybeExpiryFlow: Option.some({
            nonExpiryErrors: [
              { name: "one-time password", status: 401, error: "This operation requires a one-time password." },
              { name: "forbidden", status: 403, error: "Forbidden" },
              { name: "rate limit", status: 429, error: "Too Many Requests" },
              { name: "outage", status: 503, error: "Service Unavailable" },
            ].map(({ name, status, error }) => ({
              name,
              trigger: injectListReply(() => json({ error }, status), String(status)),
              restore: restoreList,
            })),
            triggerExpiry: injectListReply(() => json({ error: "Unauthorized" }, 401), "sign in again"),
            restoreAfterExpiry: restoreList,
            reconnect: async () => {
              state.sessionToken = REPLACEMENT_TOKEN;
              const connection = await connect();
              expect(state.endedWebSessions).toEqual([SESSION_TOKEN]);
              const accounts = await read("connection:forOrganization", { organization: ORGANIZATION });
              expect(accounts).toMatchObject([{ connection, status: { _tag: "Connected" } }]);
              expect(JSON.stringify(await storedConnections())).not.toContain(REPLACEMENT_TOKEN);
              await verifyPackageList({ connection, organization: ORGANIZATION });
              return connection;
            },
          }),
          maybeVerifyDisconnected: Option.some(async () => {
            expect(state.endedWebSessions).toEqual([SESSION_TOKEN, REPLACEMENT_TOKEN]);
            expect(await storedConnections()).toEqual([]);
          }),
        },
      ],
    };
    expect(await Effect.runPromise(runConnectorConformance(spec))).toEqual({
      resourceTypesCount: 2,
      schemaProviders: ["package-registry"],
      verifiedAccountKinds: [kind],
    });
    expect(passkey.asked).toHaveLength(1);
  });
});

describe("integrated connect -> passkey setup -> 2FA writes -> issue -> disconnect lifecycle", () => {
  test("drives browser login, passkey setup proof, guarded setup/update/remove via org passkey, OIDC issue, and session revocation", async () => {
    await withNpmSite(server.url.origin, async () => {
      const connection = await connectViaBrowser();
      await configureSigner();

      // Account starts SetupIncomplete until passkey setup is proven.
      expect(await read("connection:forOrganization", { organization: ORGANIZATION })).toMatchObject([
        { connection, status: { _tag: "SetupIncomplete", missing: ["passkey"] } },
      ]);

      // Complete passkey setup step through real loopback WebAuthn ceremony.
      expect(await run("connection:completeSetupStep", { connection, organization: ORGANIZATION, step: "passkey" })).toEqual({ status: "completed" });
      expect(await read("connection:forOrganization", { organization: ORGANIZATION })).toMatchObject([{ connection, status: { _tag: "Connected" } }]);

      // Provision a new package (both PUT placeholder and POST trust hit 2FA and auto-approve via org passkey).
      expect(
        await run("packages:setup", {
          connection,
          organization: ORGANIZATION,
          id: "@acme/widget",
          repository: REPO_REF,
        }),
      ).toMatchObject({
        status: "ready",
        resource: { id: "@acme/widget", access: "public", publishers: [{ environment: "latest", status: "unvalidated" }] },
      });

      // Update package access (POST /access hits 2FA and auto-approves via org passkey).
      expect(
        await run("packages:update", {
          connection,
          organization: ORGANIZATION,
          id: "@acme/widget",
          changes: { access: "restricted" },
        }),
      ).toMatchObject({
        status: "ready",
        resource: { id: "@acme/widget", access: "restricted" },
      });

      // Issue per-package OIDC publish token for the bound repository deploy job.
      const issued = await run("connection:issue", {
        connection,
        organization: ORGANIZATION,
        grant: { resourceType: "package", instance: "@acme/widget", permission: "publish" },
        job: { repository: REPO, environment: "latest", step: "deploy", idToken: await makeIdToken() },
      });
      expect(issued).toMatchObject({ status: "issued", variables: { NPM_TOKEN: "oidc-pub-token:@acme/widget" } });
      expect(JSON.stringify(issued)).not.toContain(SESSION_TOKEN);

      // Unpublish package (DELETE /-rev hits 2FA and auto-approves via org passkey).
      expect(
        await run("packages:remove", {
          connection,
          organization: ORGANIZATION,
          id: "@acme/widget",
        }),
      ).toEqual({ status: "removed" });
      expect(state.packages.has("@acme/widget")).toBe(false);

      // 5 WebAuthn signatures: completeSetupStep + PUT placeholder + POST trust + POST access + DELETE unpublish.
      expect(passkey.asked).toHaveLength(5);

      // Disconnect revokes the browser session at npm.
      expect(await run("connection:disconnect", { connection, organization: ORGANIZATION })).toEqual({ status: "disconnected" });
      expect(state.endedWebSessions).toEqual([SESSION_TOKEN]);
    });
  });
});

describe("granular token 403 refusal and legacy token handling", () => {
  const seedLegacyConnection = async (endable: boolean): Promise<string> => {
    const sealed = await import("jive-abstract-connector").then(({ sealCredential }) =>
      sealCredential(
        Option.fromUndefinedOr(process.env["CONNECTION_KEY"]),
        npmBlob({ token: LEGACY_TOKEN, endable, maybeSessionExpiresAt: Option.none(), maybePasskeyId: Option.none() }),
        JSON.stringify([ORGANIZATION, "npm"]),
      ),
    );
    if (typeof sealed === "string") throw new Error(sealed);
    return await t.run(({ db }) =>
      db.insert("connections", {
        organization: ORGANIZATION,
        system: "npm",
        account: { id: "acme-bot", name: "acme-bot" },
        reach: ["*"],
        sealed: sealed.sealed,
        keyVersion: sealed.keyVersion,
        ...NO_END,
        refreshable: false,
        refreshLockedUntil: 0,
        connectedAt: Date.now(),
      }),
    );
  };

  test("returns actionable TRUST_REFUSED_TOKEN guidance when npm answers 403 on trust endpoints without expiring sign-in", async () => {
    const connection = await seedLegacyConnection(false);
    state.requirePasskey = false;
    state.trustForbidden403 = true;

    const answer = await run("packages:setup", {
      connection,
      organization: ORGANIZATION,
      id: "@acme/existing",
      repository: REPO_REF,
    });
    expect(answer).toMatchObject({
      status: "refused",
      reason: expect.stringContaining("granular access token that bypasses two-factor authentication"),
    });
    expect(JSON.stringify(answer)).not.toContain(LEGACY_TOKEN);
    // 403 is a permission/token-type refusal, never SignInExpired.
    expect(await read("connection:forOrganization", { organization: ORGANIZATION })).toMatchObject([{ connection, status: { _tag: "SetupIncomplete" } }]);
  });

  test.each([
    { name: "HTTP 204", status: 204, expected: "disconnected" },
    { name: "HTTP 401 (already revoked)", status: 401, expected: "disconnected" },
    { name: "HTTP 404 (already gone)", status: 404, expected: "disconnected" },
    { name: "HTTP 500 (server error keeps connection)", status: 500, expected: "refused" },
  ])("disconnecting an endable legacy non-session token hits DELETE /-/npm/v1/tokens/token/<token> ($name)", async ({ status, expected }) => {
    const connection = await seedLegacyConnection(true);
    state.legacyEndStatus = status;
    const answer = await run("connection:disconnect", { connection, organization: ORGANIZATION });
    expect(answer).toMatchObject({ status: expected });
    expect(JSON.stringify(answer)).not.toContain(LEGACY_TOKEN);
    expect(state.endedLegacyTokens).toEqual([LEGACY_TOKEN]);
    expect(state.endedWebSessions).toEqual([]);
  });

  test("disconnecting a non-endable legacy token leaves it untouched at npm", async () => {
    const connection = await seedLegacyConnection(false);
    expect(await run("connection:disconnect", { connection, organization: ORGANIZATION })).toEqual({ status: "disconnected" });
    expect(state.endedLegacyTokens).toEqual([]);
    expect(state.endedWebSessions).toEqual([]);
  });

  test("connection:connect refuses granular tokens without sessionExpiresAt and malformed/blank blobs", async () => {
    for (const blob of [
      npmBlob({ token: LEGACY_TOKEN, endable: false, maybeSessionExpiresAt: Option.none(), maybePasskeyId: Option.none() }),
      npmBlob({ token: "   ", endable: false, maybeSessionExpiresAt: Option.some(Date.now() + NPM_SESSION_MINUTES * 60_000), maybePasskeyId: Option.none() }),
      "not-json",
    ]) {
      const answer = await run("connection:connect", {
        organization: ORGANIZATION,
        reach: ["*"],
        requested: EVERY_RESOURCE_TYPE,
        blob,
      });
      expect(answer).toMatchObject({ status: "refused" });
      expect(JSON.stringify(answer)).not.toContain(LEGACY_TOKEN);
    }
  });
});

describe("Cloudflare challenge and WebAuthn rejection E2E fallback", () => {
  test.each<{
    readonly name: string;
    readonly setupChallenge: () => void;
  }>([
    {
      name: "Cloudflare 403 cf-mitigated challenge on GET",
      setupChallenge: () => {
        state.maybeGetSecurityPageOverride = Option.some(
          () => new Response("<title>Just a moment...</title>", { status: 403, headers: { "cf-mitigated": "challenge" } }),
        );
      },
    },
    {
      name: "Cloudflare 503 challenge on GET",
      setupChallenge: () => {
        state.maybeGetSecurityPageOverride = Option.some(() => new Response("Just a moment", { status: 503 }));
      },
    },
    {
      name: "Cloudflare 403 cf-mitigated challenge on POST assertion submission",
      setupChallenge: () => {
        state.maybePostSecurityPageOverride = Option.some(() => new Response("blocked", { status: 403, headers: { "cf-mitigated": "challenge" } }));
      },
    },
    {
      name: "npm 200 form errorCount > 0 on POST assertion submission",
      setupChallenge: () => {
        state.maybePostSecurityPageOverride = Option.some(() => json({ errorCount: 1 }));
      },
    },
  ])("falls back cleanly to passkeyApproval / personNeeded when $name hits setup, update, and remove", async ({ setupChallenge }) => {
    await withNpmSite(server.url.origin, async () => {
      const connection = await connectViaBrowser();
      await configureSigner();

      // Provision a package first without challenge so we can test update + remove under challenge too.
      expect(
        await run("packages:setup", {
          connection,
          organization: ORGANIZATION,
          id: "@acme/target",
          repository: REPO_REF,
        }),
      ).toMatchObject({ status: "ready" });

      setupChallenge();

      // New package setup falls back to passkeyApproval instead of crashing.
      const setupAnswer = await run("packages:setup", {
        connection,
        organization: ORGANIZATION,
        id: "@acme/blocked",
        repository: REPO_REF,
      });
      expect(setupAnswer).toMatchObject({ status: "passkeyApproval", rpId: NPM_RP_ID });
      expect(JSON.stringify(setupAnswer)).not.toContain(SESSION_TOKEN);

      // Access update falls back to passkeyApproval.
      const updateAnswer = await run("packages:update", {
        connection,
        organization: ORGANIZATION,
        id: "@acme/target",
        changes: { access: "restricted" },
      });
      expect(updateAnswer).toMatchObject({ status: "passkeyApproval", rpId: NPM_RP_ID });

      // Remove falls back to personNeeded.
      const removeAnswer = await run("packages:remove", {
        connection,
        organization: ORGANIZATION,
        id: "@acme/target",
      });
      expect(removeAnswer).toMatchObject({ status: "personNeeded", url: expect.stringContaining("https://www.npmjs.com/auth/cli/") });
    });
  });

  test("resumes a pending human passkeyApproval across packages:setup and packages:update once npm doneUrl approves", async () => {
    await withNpmSite(server.url.origin, async () => {
      const connection = await connectViaBrowser();
      // No org passkey signer configured -> human passkeyApproval path.
      let maybeOtpApproved = Option.none<string>();
      state.maybeDoneOverride = Option.some(() =>
        Option.match(maybeOtpApproved, {
          onNone: () => empty(202),
          onSome: (otp) => json({ token: otp }),
        }),
      );

      // 1. Setup returns passkeyApproval and records pending approval.
      expect(
        await run("packages:setup", {
          connection,
          organization: ORGANIZATION,
          id: "@acme/human",
          repository: REPO_REF,
        }),
      ).toMatchObject({ status: "passkeyApproval", rpId: NPM_RP_ID });

      // 2. While doneUrl returns 202, repeat call still returns passkeyApproval without retrying PUT.
      state.requests = [];
      expect(
        await run("packages:setup", {
          connection,
          organization: ORGANIZATION,
          id: "@acme/human",
          repository: REPO_REF,
        }),
      ).toMatchObject({ status: "passkeyApproval", rpId: NPM_RP_ID });
      expect(state.requests.every((entry) => entry.startsWith("GET /-/v1/done"))).toBe(true);

      // 3. Human approves -> doneUrl returns OTP -> setup resumes with npm-otp and succeeds.
      state.requirePasskey = false;
      maybeOtpApproved = Option.some("human-otp-1");
      expect(
        await run("packages:setup", {
          connection,
          organization: ORGANIZATION,
          id: "@acme/human",
          repository: REPO_REF,
        }),
      ).toMatchObject({ status: "ready", resource: { id: "@acme/human" } });
      expect(await t.run(({ db }) => db.query("passkeyApprovals").withIndex("by_creation_time").take(256))).toEqual([]);

      // 4. Same resume flow for packages:update.
      state.requirePasskey = true;
      maybeOtpApproved = Option.none();
      expect(
        await run("packages:update", {
          connection,
          organization: ORGANIZATION,
          id: "@acme/human",
          changes: { access: "restricted" },
        }),
      ).toMatchObject({ status: "passkeyApproval", rpId: NPM_RP_ID });

      state.requirePasskey = false;
      maybeOtpApproved = Option.some("human-otp-2");
      expect(
        await run("packages:update", {
          connection,
          organization: ORGANIZATION,
          id: "@acme/human",
          changes: { access: "restricted" },
        }),
      ).toMatchObject({ status: "ready", resource: { id: "@acme/human", access: "restricted" } });
    });
  });
});

describe("HTTP error contracts, unpublish races, and organizations CRUD", () => {
  test("handles 409 revision conflict (keeps binding) and 404 delete race (returns missing and cleans up binding)", async () => {
    const connection = await connectViaBrowser();
    state.requirePasskey = false;
    expect(
      await run("packages:setup", {
        connection,
        organization: ORGANIZATION,
        id: "@acme/existing",
        repository: REPO_REF,
      }),
    ).toMatchObject({ status: "ready" });

    // 409 revision conflict refuses and keeps package record.
    state.maybeDeleteOverrideStatus = Option.some(409);
    expect(
      await run("packages:remove", {
        connection,
        organization: ORGANIZATION,
        id: "@acme/existing",
      }),
    ).toMatchObject({ status: "refused", reason: expect.stringContaining("409") });
    expect(await read("resource:packagesOfCodeRepositories", { codeRepositoryIds: [REPO.id] })).toHaveLength(1);

    // 404 on DELETE (raced unpublish) returns missing and removes local binding.
    state.maybeDeleteOverrideStatus = Option.some(404);
    expect(
      await run("packages:remove", {
        connection,
        organization: ORGANIZATION,
        id: "@acme/existing",
      }),
    ).toEqual({ status: "missing" });
    expect(await read("resource:packagesOfCodeRepositories", { codeRepositoryIds: [REPO.id] })).toEqual([]);
  });

  test("truncates overlong registry error bodies to 300 chars and strips control characters", async () => {
    const connection = await connectViaBrowser();
    state.maybeErrorBodyOverride = Option.some(() => new Response(`bad\n\r\t\u0007${"x".repeat(400)}`, { status: 502 }));
    const answer = Schema.decodeUnknownSync(Schema.Struct({ status: Schema.Literal("refused"), reason: Schema.String }))(
      await run("organizations:get", {
        connection,
        organization: ORGANIZATION,
        id: "acme",
      }),
    );
    expect(answer.reason).toContain("502");
    expect(answer.reason).toContain("…");
    expect(answer.reason).not.toContain("\n");
    expect(answer.reason).not.toContain("\r");
    expect(answer.reason).not.toContain("\u0007");
  });

  test("organizations resource supports get (200/404/401/invalid), create/remove personNeeded, update ready, and list refused", async () => {
    const connection = await connectViaBrowser();

    expect(await run("organizations:get", { connection, organization: ORGANIZATION, id: "acme" })).toEqual({
      status: "found",
      resource: { id: "acme", name: "acme" },
    });
    expect(await run("organizations:get", { connection, organization: ORGANIZATION, id: "missing-org" })).toEqual({ status: "missing" });
    expect(await run("organizations:create", { connection, organization: ORGANIZATION, spec: { name: "new-org" } })).toMatchObject({
      status: "personNeeded",
      url: "https://www.npmjs.com/org/create",
    });
    expect(await run("organizations:update", { connection, organization: ORGANIZATION, id: "acme", changes: {} })).toEqual({
      status: "ready",
      resource: { id: "acme", name: "acme" },
    });
    expect(await run("organizations:remove", { connection, organization: ORGANIZATION, id: "acme" })).toMatchObject({
      status: "personNeeded",
      url: "https://www.npmjs.com/settings/acme/members",
    });
    expect(await run("organizations:list", { connection, organization: ORGANIZATION, parent: {} })).toMatchObject({ status: "refused" });

    // 401 on organization lookup marks SignInExpired.
    state.maybeEveryAuthCall = Option.some(() => json({ error: "Unauthorized" }, 401));
    expect(await run("organizations:get", { connection, organization: ORGANIZATION, id: "acme" })).toMatchObject({ status: "refused" });
    expect(await read("connection:forOrganization", { organization: ORGANIZATION })).toMatchObject([{ connection, status: { _tag: "SignInExpired" } }]);
  });

  test("web-auth page with non-matching allowCredentials rejects before POSTing", async () => {
    await withNpmSite(server.url.origin, async () => {
      const connection = await connectViaBrowser();
      await configureSigner();
      state.maybeGetSecurityPageOverride = Option.some(() =>
        html(pageWith({ ...asking(NPM_RP_ID, ["some-other-passkey"]), action: "/login/security-key/mismatch" })),
      );
      const answer = await run("connection:completeSetupStep", { connection, organization: ORGANIZATION, step: "passkey" });
      expect(answer).toMatchObject({ status: "refused", reason: expect.stringContaining("different security key") });
      expect(state.requests.some((entry) => entry.startsWith("POST /login/security-key/"))).toBe(false);
    });
  });
});
