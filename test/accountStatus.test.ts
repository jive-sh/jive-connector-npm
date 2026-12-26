import { afterAll, beforeAll, beforeEach, describe, expect, test } from "bun:test";
import { convexTest, type TestConvex } from "convex-test";
import { actionGeneric, createFunctionHandle, makeFunctionReference } from "convex/server";
import { v } from "convex/values";
import { npmBlob } from "../src/blob";
import * as connection from "../src/component/connection";
import * as organizations from "../src/component/organizations";
import * as packages from "../src/component/packages";
import * as passkeyReference from "../src/component/passkeyReference";
import * as resource from "../src/component/resource";
import schema from "../src/component/schema";
import { EVERY_RESOURCE_TYPE } from "../src/component/npm/credential";
import { NPM_RP_ID, toBase64Url } from "../src/npmSecurityKey";

/**
 * An npm account's status: which of npm's answers end a sign-in, and what proves the organization's passkey is one of
 * the account's security keys. npm is a server of this process; nothing here reaches npm.
 */

const ORGANIZATION = "acme-organization";
const CREDENTIAL = "organization-passkey";
const HOLDER = "account:owner";
const PACKAGE = "@acme/site";

type Answer = () => Response;
const json = (body: unknown, init?: ResponseInit): Answer => () => Response.json(body, init);

/** npm's page as its CLI's browser approval serves it, asking for one of the account's `keys`. */
const securityKeyPage = (keys: ReadonlyArray<string>): Answer => () => new Response(`<!doctype html><script>window.__context__ = ${JSON.stringify({
  headerName: "x-spiferack",
  hash: "manifest",
  context: {
    publicKeyCredentialRequestOptions: { challenge: toBase64Url(new Uint8Array(16).fill(5)), rpId: NPM_RP_ID, allowCredentials: keys.map((id) => ({ type: "public-key", id })) },
    csrftoken: "csrf",
    action: "/login/security-key/1",
    isNewPublishAuthEscalation: true,
  },
})}</script>`, { headers: { "content-type": "text/html" } });

const npm = {
  /** npm's answer to every call that acts as the account, when it isn't the usual one. */
  everyCall: [] as Array<Answer>,
  packages: {} as Record<string, string>,
  challenges: true,
  page: securityKeyPage([CREDENTIAL]),
  approves: true,
  submitted: 0,
  requests: [] as Array<string>,
};

let server: ReturnType<typeof Bun.serve>;
let t: TestConvex<typeof schema>;
const signed: Array<{ readonly key: string; readonly rpId: string }> = [];

const keys = {
  sign: actionGeneric({
    args: { key: v.string(), rpId: v.string(), credentialId: v.optional(v.string()), signedBytes: v.bytes() },
    handler: async (_ctx, { key, rpId }) => {
      signed.push({ key, rpId });
      return { credentialId: CREDENTIAL, signature: new Uint8Array(64).fill(1).buffer };
    },
  }),
  handle: actionGeneric({ args: {}, handler: async () => await createFunctionHandle(makeFunctionReference<"action">("keys:sign")) }),
};

const action = (name: string) => makeFunctionReference<"action">(name);
const mutation = (name: string) => makeFunctionReference<"mutation">(name);
const query = (name: string) => makeFunctionReference<"query">(name);

beforeAll(() => {
  server = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    fetch: (request) => {
      const { pathname, origin } = new URL(request.url);
      npm.requests.push(`${request.method} ${pathname}`);
      if (pathname === "/auth/cli/1") return npm.page();
      if (pathname === "/login/security-key/1") { npm.submitted += 1; return Response.json({ ok: true }); }
      if (pathname === "/-/v1/done") return npm.approves && npm.submitted > 0 ? Response.json({ token: "one-time-result" }) : new Response(null, { status: 202 });
      // Anyone may read a package's document, so this one read carries no token.
      if (pathname === "/@acme%2fsite") return Response.json({ name: PACKAGE, maintainers: [{ name: "acme-bot" }], versions: {} });
      const [everyCall] = npm.everyCall;
      if (everyCall !== undefined) return everyCall();
      if (pathname === "/-/whoami") return Response.json({ username: "acme-bot" });
      if (pathname === "/-/user/acme-bot/package") return Response.json(npm.packages);
      if (pathname === "/-/package/@acme%2fsite/trust") {
        return npm.challenges ? Response.json({ authUrl: `${origin}/auth/cli/1`, doneUrl: `${origin}/-/v1/done?authId=1` }, { status: 401 }) : Response.json([]);
      }
      if (pathname === "/-/package/@acme%2fsite/visibility") return Response.json({ [PACKAGE]: "public" });
      return new Response("no", { status: 404 });
    },
  });
  process.env["CONNECTION_KEY"] = `1:${btoa(String.fromCharCode(...new Uint8Array(32).fill(7)))}`;
  process.env["NPM_REGISTRY_URL"] = `http://127.0.0.1:${server.port}`;
});

afterAll(async () => {
  for (const name of ["CONNECTION_KEY", "NPM_REGISTRY_URL"]) delete process.env[name];
  await server.stop(true);
});

beforeEach(() => {
  Object.assign(npm, { everyCall: [], packages: { "@acme/read-only": "read", [PACKAGE]: "write" }, challenges: true, page: securityKeyPage([CREDENTIAL]), approves: true, submitted: 0, requests: [] });
  signed.length = 0;
  t = convexTest(schema, {
    "/convex/_generated/api.js": async () => ({}),
    "/convex/connection.ts": async () => connection,
    "/convex/keys.ts": async () => keys,
    "/convex/organizations.ts": async () => organizations,
    "/convex/packages.ts": async () => packages,
    "/convex/passkeyReference.ts": async () => passkeyReference,
    "/convex/resource.ts": async () => resource,
  });
});

const connect = async (): Promise<string> => {
  const answer = await t.action(action("connection:connect"), {
    organization: ORGANIZATION, reach: ["*"], requested: [...EVERY_RESOURCE_TYPE],
    blob: npmBlob({ token: "npm-session", endable: false, sessionExpiresAt: Date.now() + 60 * 60 * 1000 }),
  });
  expect(answer).toMatchObject({ status: "connected" });
  await t.mutation(mutation("connection:allow"), {
    connection: answer.connection, organization: ORGANIZATION, holder: HOLDER,
    grants: ["publish", "administer"].map((permission) => ({ resourceType: "package", instance: "*", permission })),
  });
  return answer.connection;
};
const giveSigner = async () => {
  await t.mutation(mutation("connection:configurePasskeySigner"), { organization: ORGANIZATION, signer: await t.action(action("keys:handle"), {}), key: "npm-connector-key" });
};
const listed = async () => (await t.query(query("connection:forOrganization"), { organization: ORGANIZATION }))[0];
const complete = (id: string, input: { readonly organization?: string; readonly step?: string } = {}) =>
  t.action(action("connection:completeSetupStep"), { connection: id, organization: input.organization ?? ORGANIZATION, step: input.step ?? "passkey" });
const readPackage = (id: string) => t.action(action("packages:get"), { connection: id, caller: { holder: HOLDER, organization: ORGANIZATION }, id: PACKAGE });

const INCOMPLETE = { _tag: "SetupIncomplete", missing: ["passkey"] };

describe("npm's answers and the account's sign-in", () => {
  test("npm refusing the token marks the sign-in expired, and a new sign-in clears it", async () => {
    const id = await connect();
    expect(await listed()).toMatchObject({ status: INCOMPLETE });
    npm.everyCall = [json({ error: "Unauthorized" }, { status: 401 })];
    expect(await readPackage(id)).toMatchObject({ status: "refused", reason: expect.stringContaining("sign in again") });
    expect(await listed()).toMatchObject({ status: { _tag: "SignInExpired" } });
    npm.everyCall = [];
    expect(await connect()).toBe(id);
    expect(await listed()).toMatchObject({ status: INCOMPLETE });
  });

  test.each<{ readonly name: string; readonly answer: Answer }>([
    { name: "a one-time password request", answer: json({ error: "This operation requires a one-time password from your authenticator." }, { status: 401 }) },
    { name: "a one-time password challenge", answer: json({}, { status: 401, headers: { "www-authenticate": "OTP" } }) },
    { name: "a refused address", answer: json({}, { status: 401, headers: { "www-authenticate": "ipaddress" } }) },
    { name: "npm's security-key page", answer: json({ authUrl: "https://www.npmjs.com/auth/cli/1", doneUrl: "https://registry.npmjs.org/-/v1/done?authId=1" }, { status: 401 }) },
    { name: "a missing permission", answer: json({ error: "Forbidden" }, { status: 403 }) },
    { name: "a rate limit", answer: json({ error: "Too Many Requests" }, { status: 429 }) },
    { name: "an outage", answer: json({ error: "Service Unavailable" }, { status: 503 }) },
  ])("$name leaves the sign-in as it was", async ({ answer }) => {
    const id = await connect();
    npm.everyCall = [answer];
    await readPackage(id).then(() => {}, () => {});
    expect(await listed()).toMatchObject({ status: INCOMPLETE });
  });
});

describe("the organization's passkey as the account's security key", () => {
  test("npm approving the page the passkey answered completes the setup, and changes nothing at npm", async () => {
    const id = await connect();
    await giveSigner();
    expect(await listed()).toMatchObject({ setup: [{ step: "passkey", rpId: NPM_RP_ID, url: "https://www.npmjs.com/settings/acme-bot/tfa", signerConfigured: true }] });
    expect(await complete(id)).toMatchObject({ status: "completed" });
    expect(await listed()).toMatchObject({ status: { _tag: "Connected" }, setup: [{ completedAt: expect.any(Number) }] });
    expect(signed).toEqual([{ key: "npm-connector-key", rpId: NPM_RP_ID }]);
    // The only request that isn't a read is npm's own form.
    expect(npm.requests.filter((request) => !request.startsWith("GET"))).toEqual(["POST /login/security-key/1"]);
  });

  test.each<{ readonly name: string; readonly change: Partial<typeof npm>; readonly signatures: number }>([
    { name: "npm lists other keys for the account", change: { page: securityKeyPage(["someone-elses-key"]) }, signatures: 1 },
    { name: "npm never confirms the key", change: { approves: false }, signatures: 1 },
    { name: "npm doesn't ask for a key", change: { challenges: false }, signatures: 0 },
    { name: "the account may write no package", change: { packages: { "@acme/read-only": "read" } }, signatures: 0 },
    { name: "a bot check stands in front of npm's page", change: { page: () => new Response("<title>Just a moment...</title>", { status: 403, headers: { "cf-mitigated": "challenge" } }) }, signatures: 0 },
  ])("stays incomplete, with a reason, when $name", async ({ change, signatures }) => {
    const id = await connect();
    await giveSigner();
    Object.assign(npm, change);
    const answer = await complete(id);
    expect(answer).toMatchObject({ status: "refused" });
    expect(answer.reason).not.toContain("npm-session");
    expect(await listed()).toMatchObject({ status: INCOMPLETE });
    expect(signed).toHaveLength(signatures);
  });

  test("another organization, and a step npm doesn't have, complete nothing", async () => {
    const id = await connect();
    await giveSigner();
    expect(await complete(id, { organization: "another-organization" })).toMatchObject({ status: "missing" });
    expect(await complete(id, { step: "something-else" })).toMatchObject({ status: "refused" });
    expect(await listed()).toMatchObject({ status: INCOMPLETE });
    expect(signed).toEqual([]);
  });

  test("a sign-in npm no longer accepts is found while checking the key", async () => {
    const id = await connect();
    await giveSigner();
    npm.everyCall = [json({ error: "Unauthorized" }, { status: 401 })];
    expect(await complete(id)).toMatchObject({ status: "refused" });
    expect(await listed()).toMatchObject({ status: { _tag: "SignInExpired" } });
  });
});
