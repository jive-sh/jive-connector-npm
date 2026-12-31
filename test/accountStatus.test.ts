import { afterAll, beforeAll, beforeEach, describe, expect, test } from "bun:test";
import { convexTest, type TestConvex } from "convex-test";
import { makeFunctionReference } from "convex/server";
import { Array as Arr, Option, Schema } from "effect";
import { npmBlob } from "../src/blob";
import * as connection from "../src/component/connection";
import * as organizations from "../src/component/organizations";
import * as packages from "../src/component/packages";
import * as passkeyReference from "../src/component/passkeyReference";
import * as resource from "../src/component/resource";
import schema from "../src/component/schema";
import { EVERY_RESOURCE_TYPE } from "../src/component/npm/credential";
import { NPM_RP_ID } from "../src/npmSecurityKey";
import { connectionKey } from "./environment";
import { empty, json } from "./json";
import { asking, html, makePasskey, pageWith, withNpmSite, type Passkey } from "./passkey";

/**
 * An npm account's status: which of npm's answers end a sign-in, and what proves the organization's passkey is one of
 * the account's security keys. npm is a server of this process; nothing here reaches npm.
 */

const ORGANIZATION = "acme-organization";
const CREDENTIAL = "organization-passkey";
const HOLDER = "account:owner";
const PACKAGE = "@acme/site";

type Answer = () => Response;

/** npm's page as its CLI's browser approval serves it, asking for one of the account's `keys`. */
const securityKeyPage =
  (keys: ReadonlyArray<string>): Answer =>
  () =>
    html(pageWith({ ...asking(NPM_RP_ID, keys), action: "/login/security-key/1", isNewPublishAuthEscalation: true }));

interface Npm {
  /** npm's answer to every call that acts as the account, when it isn't the usual one. */
  readonly maybeEveryCall: Option.Option<Answer>;
  /** The account's packages, with its permission on each. */
  readonly packages: Readonly<Record<string, string>>;
  readonly challenges: boolean;
  readonly page: Answer;
  readonly approves: boolean;
  readonly maybeDone: Option.Option<Answer>;
}
/** How npm answers, as each test starts from it. */
const USUAL: Npm = {
  maybeEveryCall: Option.none(),
  packages: { "@acme/read-only": "read", [PACKAGE]: "write" },
  challenges: true,
  page: securityKeyPage([CREDENTIAL]),
  approves: true,
  maybeDone: Option.none(),
};
let npm = USUAL;
let submitted = 0;
let requests: Array<string> = [];

const serve = () =>
  Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    fetch: (request) => {
      const { pathname, origin } = new URL(request.url);
      requests.push(`${request.method} ${pathname}`);
      if (pathname === "/auth/cli/1") return npm.page();
      if (pathname === "/login/security-key/1") {
        submitted += 1;
        return json({ ok: true });
      }
      if (pathname === "/-/v1/done") {
        if (Option.isSome(npm.maybeDone)) return npm.maybeDone.value();
        return npm.approves && submitted > 0 ? json({ token: "one-time-result" }) : empty(202);
      }
      // Anyone may read a package's document, so this one read carries no token.
      if (pathname === "/@acme%2fsite") return json({ name: PACKAGE, maintainers: [{ name: "acme-bot" }], versions: {} });
      if (Option.isSome(npm.maybeEveryCall)) return npm.maybeEveryCall.value();
      if (pathname === "/-/whoami") return json({ username: "acme-bot" });
      if (pathname === "/-/user/acme-bot/package") return json(npm.packages);
      if (pathname === "/-/package/@acme%2fsite/trust") {
        return npm.challenges ? json({ authUrl: `https://${NPM_RP_ID}/auth/cli/1`, doneUrl: `${origin}/-/v1/done?authId=1` }, 401) : json([]);
      }
      if (pathname === "/-/package/@acme%2fsite/visibility") return json({ [PACKAGE]: "public" });
      return new Response("no", { status: 404 });
    },
  });
let server: ReturnType<typeof serve>;
let t: TestConvex<typeof schema>;
let passkey: Passkey;

const run = async (name: string, args: Readonly<Record<string, unknown>>): Promise<unknown> => t.action(makeFunctionReference<"action">(name), args);
const write = async (name: string, args: Readonly<Record<string, unknown>>): Promise<unknown> => t.mutation(makeFunctionReference<"mutation">(name), args);

beforeAll(() => {
  server = serve();
  process.env["CONNECTION_KEY"] = connectionKey(7);
  process.env["NPM_REGISTRY_URL"] = server.url.origin;
});

afterAll(async () => {
  for (const name of ["CONNECTION_KEY", "NPM_REGISTRY_URL"]) delete process.env[name];
  await server.stop(true);
});

beforeEach(async () => {
  npm = USUAL;
  submitted = 0;
  requests = [];
  passkey = await makePasskey(CREDENTIAL);
  t = convexTest(schema, {
    "/convex/_generated/api.js": async () => ({}),
    "/convex/connection.ts": async () => connection,
    "/convex/keys.ts": async () => passkey.functions,
    "/convex/organizations.ts": async () => organizations,
    "/convex/packages.ts": async () => packages,
    "/convex/passkeyReference.ts": async () => passkeyReference,
    "/convex/resource.ts": async () => resource,
  });
});

const connect = async (): Promise<string> => {
  const { connection: id } = Schema.decodeUnknownSync(Schema.Struct({ status: Schema.Literal("connected"), connection: Schema.String }))(
    await run("connection:connect", {
      organization: ORGANIZATION,
      reach: ["*"],
      requested: EVERY_RESOURCE_TYPE,
      blob: npmBlob({ token: "npm-session", endable: false, maybeSessionExpiresAt: Option.some(Date.now() + 60 * 60 * 1000), maybePasskeyId: Option.none() }),
    }),
  );
  await write("connection:allow", {
    connection: id,
    organization: ORGANIZATION,
    holder: HOLDER,
    grants: ["publish", "administer"].map((permission) => ({ resourceType: "package", instance: "*", permission })),
  });
  return id;
};
const giveSigner = async () => {
  await write("connection:configurePasskeySigner", { organization: ORGANIZATION, signer: await run("keys:handle", {}), key: "npm-connector-key" });
};
/** The organization's one account, as it is listed. */
const listed = async (): Promise<unknown> => {
  const accounts: ReadonlyArray<unknown> = await t.query(makeFunctionReference<"query">("connection:forOrganization"), { organization: ORGANIZATION });
  return Option.getOrThrow(Arr.head(accounts));
};
const complete = (id: string, organization = ORGANIZATION, step = "passkey") =>
  withNpmSite(server.url.origin, () => run("connection:completeSetupStep", { connection: id, organization, step }));
const readPackage = (id: string) => run("packages:get", { connection: id, caller: { holder: HOLDER, organization: ORGANIZATION }, id: PACKAGE });

const INCOMPLETE = { _tag: "SetupIncomplete", missing: ["passkey"] };

describe("npm's answers and the account's sign-in", () => {
  test("npm refusing the token marks the sign-in expired, and a new sign-in clears it", async () => {
    const id = await connect();
    expect(await listed()).toMatchObject({ status: INCOMPLETE });
    npm = { ...USUAL, maybeEveryCall: Option.some(() => json({ error: "Unauthorized" }, 401)) };
    expect(await readPackage(id)).toMatchObject({ status: "refused", reason: expect.stringContaining("sign in again") });
    expect(await listed()).toMatchObject({ status: { _tag: "SignInExpired" } });
    npm = USUAL;
    expect(await connect()).toBe(id);
    expect(await listed()).toMatchObject({ status: INCOMPLETE });
  });

  test.each<{ readonly name: string; readonly answer: Answer }>([
    { name: "a one-time password request", answer: () => json({ error: "This operation requires a one-time password from your authenticator." }, 401) },
    { name: "a one-time password challenge", answer: () => new Response("{}", { status: 401, headers: { "www-authenticate": "OTP" } }) },
    { name: "a refused address", answer: () => new Response("{}", { status: 401, headers: { "www-authenticate": "ipaddress" } }) },
    {
      name: "npm's security-key page",
      answer: () => json({ authUrl: "https://www.npmjs.com/auth/cli/1", doneUrl: "https://registry.npmjs.org/-/v1/done?authId=1" }, 401),
    },
    { name: "a missing permission", answer: () => json({ error: "Forbidden" }, 403) },
    { name: "a rate limit", answer: () => json({ error: "Too Many Requests" }, 429) },
    { name: "an outage", answer: () => json({ error: "Service Unavailable" }, 503) },
  ])("$name leaves the sign-in as it was", async ({ answer }) => {
    const id = await connect();
    npm = { ...USUAL, maybeEveryCall: Option.some(answer) };
    await readPackage(id).then(
      () => {},
      () => {},
    );
    expect(await listed()).toMatchObject({ status: INCOMPLETE });
  });
});

describe("the organization's passkey as the account's security key", () => {
  test("npm approving the page the passkey answered completes the setup, and changes nothing at npm", async () => {
    const id = await connect();
    await giveSigner();
    expect(await listed()).toMatchObject({
      setup: [{ step: "passkey", rpId: NPM_RP_ID, url: "https://www.npmjs.com/settings/acme-bot/tfa", signerConfigured: true }],
    });
    expect(await complete(id)).toMatchObject({ status: "completed" });
    expect(await listed()).toMatchObject({ status: { _tag: "Connected" }, setup: [{ completedAt: expect.any(Number) }] });
    expect(passkey.asked).toEqual([{ key: "npm-connector-key", rpId: NPM_RP_ID, maybeCredentialId: Option.none(), byteLength: 69 }]);
    // The only request that isn't a read is npm's own form.
    expect(requests.filter((request) => !request.startsWith("GET"))).toEqual(["POST /login/security-key/1"]);
  });

  test("retries past cross-IP 403 and 202 pending approval polls and completes setup once npm confirms", async () => {
    const id = await connect();
    await giveSigner();
    const answers = [json({ message: "forbidden" }, 403), empty(202), json({ token: "one-time-result" })];
    npm = { ...USUAL, maybeDone: Option.some(() => Option.getOrElse(Option.fromUndefinedOr(answers.shift()), () => empty(404))) };
    expect(await complete(id)).toMatchObject({ status: "completed" });
    expect(await listed()).toMatchObject({ status: { _tag: "Connected" }, setup: [{ completedAt: expect.any(Number) }] });
    expect(requests.filter((request) => request === "GET /-/v1/done")).toHaveLength(3);
  });

  test.each<{ readonly name: string; readonly answers: Npm; readonly signatures: number }>([
    { name: "npm lists other keys for the account", answers: { ...USUAL, page: securityKeyPage(["someone-elses-key"]) }, signatures: 1 },
    { name: "npm never confirms the key", answers: { ...USUAL, approves: false }, signatures: 1 },
    { name: "npm doesn't ask for a key", answers: { ...USUAL, challenges: false }, signatures: 0 },
    { name: "the account may write no package", answers: { ...USUAL, packages: { "@acme/read-only": "read" } }, signatures: 0 },
    {
      name: "a bot check stands in front of npm's page",
      answers: { ...USUAL, page: () => new Response("<title>Just a moment...</title>", { status: 403, headers: { "cf-mitigated": "challenge" } }) },
      signatures: 0,
    },
  ])("stays incomplete, with a reason, when $name", async ({ answers, signatures }) => {
    const id = await connect();
    await giveSigner();
    npm = answers;
    const answer = await complete(id);
    expect(answer).toMatchObject({ status: "refused", reason: expect.any(String) });
    expect(JSON.stringify(answer)).not.toContain("npm-session");
    expect(await listed()).toMatchObject({ status: INCOMPLETE });
    expect(passkey.asked).toHaveLength(signatures);
  });

  test("another organization, and a step npm doesn't have, complete nothing", async () => {
    const id = await connect();
    await giveSigner();
    expect(await complete(id, "another-organization")).toMatchObject({ status: "missing" });
    expect(await complete(id, ORGANIZATION, "something-else")).toMatchObject({ status: "refused" });
    expect(await listed()).toMatchObject({ status: INCOMPLETE });
    expect(passkey.asked).toEqual([]);
  });

  test("a sign-in npm no longer accepts is found while checking the key", async () => {
    const id = await connect();
    await giveSigner();
    npm = { ...USUAL, maybeEveryCall: Option.some(() => json({ error: "Unauthorized" }, 401)) };
    expect(await complete(id)).toMatchObject({ status: "refused" });
    expect(await listed()).toMatchObject({ status: { _tag: "SignInExpired" } });
  });
});
