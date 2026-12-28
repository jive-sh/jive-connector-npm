import { afterAll, beforeAll, beforeEach, describe, expect, test } from "bun:test";
import { convexTest, type TestConvex } from "convex-test";
import { makeFunctionReference } from "convex/server";
import { gunzipSync } from "fflate";
import { npmBlob, parseNpmBlob } from "../src/blob";
import schema from "../src/component/schema";
import { approveNpmSecurityKey } from "../src/npmSecurityKey";
import { npmSite } from "./passkey";

/**
 * What npm leaves out or sends null for, and what a caller or a stored row leaves out: each is refused or read as absent,
 * and is stored, sent and answered as the exact text below. One server answers every request with what the test gives it.
 */

interface Asked {
  readonly method: string;
  /** The path and query. */
  readonly path: string;
  readonly body: string;
}

const ORGANIZATION = "acme-organization";
const HOLDER = "repository:1";
const DEPLOY_SETUP_HOLDER = "organization:deploy-setup:550e8400-e29b-41d4-a716-446655440000";
const SESSION = '{"token":"npm-session-token-1","endable":false,"sessionExpiresAt":32503680000000}';
const text = (body: string, status = 200) => new Response(body, { status });
const NOT_FOUND = () => text('{"error":"Not found"}', 404);

let asked: Array<Asked> = [];
/** What npm answers, once the account's own name was read. */
let answer: (asked: Asked) => Response = NOT_FOUND;
let server: ReturnType<typeof serve>;
let t: TestConvex<typeof schema>;
let connection: string;

const serve = () =>
  Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    fetch: async (request) => {
      const { pathname, search } = new URL(request.url);
      const one = { method: request.method, path: `${pathname}${search}`, body: await request.text() };
      if (pathname === "/-/whoami") return text('{"username":"acme-bot"}');
      asked.push(one);
      return answer(one);
    },
  });
const call = async (name: string, args: Readonly<Record<string, unknown>>): Promise<unknown> => t.action(makeFunctionReference<"action">(name), args);
const read = async (name: string, args: Readonly<Record<string, unknown>>): Promise<unknown> => t.query(makeFunctionReference<"query">(name), args);
const write = async (name: string, args: Readonly<Record<string, unknown>>): Promise<unknown> => t.mutation(makeFunctionReference<"mutation">(name), args);
const onPackage = (id: string) => ({ connection, caller: { organization: ORGANIZATION, holder: HOLDER }, id });
const sent = (method: string): ReadonlyArray<string> => asked.filter((one) => one.method === method).map(({ body }) => body);

beforeAll(() => {
  server = serve();
});
afterAll(async () => {
  for (const name of ["CONNECTION_KEY", "NPM_REGISTRY_URL"]) delete process.env[name];
  await server.stop(true);
});
beforeEach(async () => {
  process.env["CONNECTION_KEY"] = `1:${Buffer.alloc(32, 7).toString("base64")}`;
  process.env["NPM_REGISTRY_URL"] = server.url.origin;
  answer = NOT_FOUND;
  t = convexTest(schema, {
    "/convex/_generated/api.js": async () => ({}),
    "/convex/connection.ts": () => import("../src/component/connection"),
    "/convex/packages.ts": () => import("../src/component/packages"),
    "/convex/passkeyReference.ts": () => import("../src/component/passkeyReference"),
    "/convex/resource.ts": () => import("../src/component/resource"),
    "/convex/trustData.ts": () => import("../src/component/trustData"),
  });
  const connected = await t.action(makeFunctionReference<"action", Record<string, unknown>, { readonly connection: string }>("connection:connect"), {
    organization: ORGANIZATION,
    reach: ["*"],
    requested: [{ provider: "package-registry", resourceType: "package" }],
    blob: SESSION,
  });
  connection = connected.connection;
  await write("connection:allow", {
    organization: ORGANIZATION,
    connection,
    holder: HOLDER,
    grants: ["publish", "administer"].map((permission) => ({ resourceType: "package", instance: "*", permission })),
  });
  await write("connection:allow", {
    organization: ORGANIZATION,
    connection,
    holder: DEPLOY_SETUP_HOLDER,
    grants: [{ resourceType: "package", instance: "*", permission: "administer" }],
  });
  asked = [];
});

describe("a sealed credential", () => {
  test.each([
    {
      name: "with everything",
      stored: '{"token":"t","endable":true,"sessionExpiresAt":5,"passkeyId":"k"}',
      kept: '{"token":"t","endable":true,"sessionExpiresAt":5,"passkeyId":"k"}',
    },
    { name: "with a token alone", stored: '{"token":"t"}', kept: '{"token":"t","endable":false}' },
    { name: "with values of other kinds", stored: '{"token":"t","endable":"yes","sessionExpiresAt":"5","passkeyId":7}', kept: '{"token":"t","endable":false}' },
    { name: "with nulls", stored: '{"token":"t","endable":null,"sessionExpiresAt":null,"passkeyId":null}', kept: '{"token":"t","endable":false}' },
    {
      name: "with an end that is none and an empty passkey",
      stored: '{"token":"t","endable":true,"sessionExpiresAt":0,"passkeyId":""}',
      kept: '{"token":"t","endable":true}',
    },
    {
      name: "with a broken end and a long passkey",
      stored: `{"token":"t","endable":true,"sessionExpiresAt":1.5,"passkeyId":"${"k".repeat(201)}"}`,
      kept: '{"token":"t","endable":true}',
    },
  ])("$name is kept as these exact bytes", ({ stored, kept }) => {
    expect(npmBlob(parseNpmBlob(stored))).toBe(kept);
  });

  test("that isn't one is refused", () => {
    for (const stored of ["", "nonsense", "null"]) expect(() => parseNpmBlob(stored)).toThrow();
  });
});

describe("a placeholder", () => {
  const provision = (name: string, access: string) =>
    call("packages:setup", {
      connection,
      caller: { organization: ORGANIZATION, holder: DEPLOY_SETUP_HOLDER },
      id: name,
      repository: {
        provider: "git-host",
        resourceType: "repository",
        id: "acme/site",
        system: "github",
        parts: { organization: "acme", name: "site" },
        immutableId: "1",
      },
      access,
    });

  test.each([
    { name: "site", access: "restricted", sentAccess: '"access":null' },
    { name: "@acme/site", access: "restricted", sentAccess: '"access":"restricted"' },
    { name: "@acme/site", access: "public", sentAccess: '"access":"public"' },
  ])("of $name, asked $access, is published with $sentAccess and one two-space package.json", async ({ name, access, sentAccess }) => {
    answer = ({ method, path }) => (method === "PUT" || method === "POST" ? text("{}") : path.endsWith("/trust") ? text("[]") : NOT_FOUND());
    expect(await provision(name, access)).toMatchObject({ status: "ready", resource: { name, access } });
    const [published = ""] = sent("PUT");
    expect(published).toContain(`},${sentAccess},"_attachments":`);
    const [, data = ""] = published.split('"data":"');
    const [base64 = ""] = data.split('"');
    const archive = Buffer.from(gunzipSync(new Uint8Array(Buffer.from(base64, "base64")))).toString();
    expect(archive).toContain(
      `{\n  "name": "${name}",\n  "version": "0.0.0",\n  "description": "Reserved by Jive: ${name}'s first release is published by its CI pipeline."\n}\n\0`,
    );
    expect(sent("POST")).toEqual([
      '[{"type":"github","claims":{"repository":"acme/site","workflow_ref":{"file":"pipeline.yml"},"environment":"latest"},"permissions":["createPackage"]}]',
    ]);
  });

  test("waiting on npm's page answers no passkey id while none is noted, and the noted one after", async () => {
    answer = ({ method }) =>
      method === "PUT" ? text('{"authUrl":"https://www.npmjs.com/auth/cli/1","doneUrl":"https://registry.npmjs.org/-/v1/done?authId=1"}', 401) : NOT_FOUND();
    const approval = {
      reason: "npm asks for its security key to publish site's placeholder",
      rpId: "www.npmjs.com",
      status: "passkeyApproval",
      url: "https://www.npmjs.com/auth/cli/1",
    };
    expect(JSON.stringify(await provision("site", "public"))).toBe(JSON.stringify(approval));
    await write("passkeyReference:note", { organization: ORGANIZATION, passkeyId: "key-1" });
    expect(await provision("site", "public")).toEqual({ ...approval, passkeyId: "key-1" });
  });
});

describe("a package's publishers", () => {
  const claims = (fields: string) => `{${fields}}`;
  const config = (id: string, type: string, of: string) => `{"id":"${id}","type":"${type}","claims":${of}}`;
  const COMPLETE = '"repository":"acme/site","workflow_ref":{"file":"pipeline.yml"},"environment":"latest"';

  const publishersOf = async (configs: ReadonlyArray<string>, packument: string) => {
    answer = ({ path }) => (path.endsWith("/trust") ? text(`[${configs.join(",")}]`) : path.endsWith("/visibility") ? text("{}") : text(packument));
    return await call("packages:get", onPackage("site"));
  };

  test("are only those that name a repository, a workflow file and an environment on GitHub", async () => {
    const found = await publishersOf(
      [
        config("whole", "github", claims(COMPLETE)),
        config("gitlab", "gitlab", claims(COMPLETE)),
        config("nothing", "github", "{}"),
        config("no-environment", "github", claims('"repository":"acme/site","workflow_ref":{"file":"pipeline.yml"}')),
        config("no-workflow", "github", claims('"repository":"acme/site","environment":"latest"')),
        config("three-parts", "github", claims(COMPLETE.replace("acme/site", "acme/site/x"))),
        config("no-owner", "github", claims(COMPLETE.replace("acme/site", "/site"))),
        config("no-name", "github", claims(COMPLETE.replace("acme/site", "acme/"))),
      ],
      "{}",
    );
    const publisher = { repository: { owner: "acme", name: "site" }, workflowFile: "pipeline.yml", environment: "latest", status: "unvalidated" };
    // npm said nothing of who may read it, so it is taken as restricted.
    expect(found).toEqual({ status: "found", resource: { id: "site", name: "site", access: "restricted", publishers: [publisher] } });
  });

  test("are validated by a version that names their configuration, among versions that name none", async () => {
    const versions = `{"1.0.0":{},"1.0.1":{"_npmUser":{}},"1.0.2":{"_npmUser":{"trustedPublisher":{}}},"1.0.3":{"_npmUser":{"trustedPublisher":{"oidcConfigId":"whole"}}}}`;
    const found = await publishersOf([config("whole", "github", claims(COMPLETE))], `{"versions":${versions}}`);
    expect(found).toMatchObject({ resource: { publishers: [{ status: "validated" }] } });
  });

  test("can't be read from an answer whose environment is null", async () => {
    expect(await publishersOf([config("x", "github", claims(COMPLETE.replace('"latest"', "null")))], "{}")).toMatchObject({
      status: "refused",
      reason: expect.stringContaining("unexpected response"),
    });
  });
});

describe("a removal", () => {
  const remove = (document: string, deleted: Response) => {
    answer = ({ method }) => (method === "DELETE" ? deleted.clone() : text(document));
    return call("packages:remove", onPackage("site"));
  };

  test.each([
    { name: "marked unpublished, with no versions key", document: '{"_rev":"1-a","time":{"unpublished":{}}}', expected: "missing", deletes: 0 },
    {
      name: "marked unpublished, with an empty list of versions",
      document: '{"_rev":"1-a","versions":{},"time":{"unpublished":{"time":"x"}}}',
      expected: "missing",
      deletes: 0,
    },
    {
      name: "marked unpublished beside a version",
      document: '{"_rev":"1-a","versions":{"1.0.0":{}},"time":{"unpublished":{}}}',
      expected: "removed",
      deletes: 1,
    },
    { name: "with a null mark", document: '{"_rev":"1-a","time":{"unpublished":null}}', expected: "removed", deletes: 1 },
    { name: "with no mark", document: '{"_rev":"1-a","time":{}}', expected: "removed", deletes: 1 },
    { name: "with no times", document: '{"_rev":"1-a"}', expected: "removed", deletes: 1 },
  ])("of a package $name answers $expected", async ({ document, expected, deletes }) => {
    expect(await remove(document, text("{}"))).toEqual({ status: expected });
    expect(sent("DELETE")).toHaveLength(deletes);
  });

  const policy = "You can no longer unpublish this package.\\nFailed criteria:\\nhas too many downloads\\n\\nPlease deprecate it";
  test.each([
    { name: "error", body: `{"error":"${policy}"}`, reason: "it has too many downloads" },
    { name: "message, with no error", body: `{"message":"${policy}"}`, reason: "it has too many downloads" },
    { name: "message, behind another error", body: `{"error":"no","message":"${policy}"}`, reason: "it answered 405" },
    {
      name: "error, with no criteria",
      body: '{"error":"You can no longer unpublish this package"}',
      reason: "unpublish policy (https://docs.npmjs.com/policies/unpublish). Nothing changed",
    },
    { name: "nothing", body: "{}", reason: "it answered 405" },
    { name: "text that isn't JSON", body: "no", reason: "it answered 405" },
  ])("npm refuses in its $name is refused with that reason", async ({ body, reason }) => {
    expect(await remove('{"_rev":"1-a","versions":{"1.0.0":{}}}', text(body, 405))).toMatchObject({
      status: "refused",
      reason: expect.stringContaining(reason),
    });
  });

  const DELETE_REFUSED = "npm registry: could not unpublish site (DELETE of its revision): it answered 403";
  test.each([
    { name: "a JSON error", body: '{"error":"You do not have permission to unpublish site"}', said: ', saying "You do not have permission to unpublish site"' },
    { name: "a JSON message, with no error", body: '{"message":"Forbidden"}', said: ', saying "Forbidden"' },
    { name: "a JSON error and message", body: '{"error":"first","message":"second"}', said: ', saying "first"' },
    { name: "text over several lines", body: "Forbidden:\r\n  not\tyours\u0007\u202e", said: ', saying "Forbidden: not yours"' },
    { name: "JSON naming neither", body: '{"ok":false}', said: "" },
    { name: "a blank JSON error", body: '{"error":" \\n "}', said: "" },
    { name: "JSON that isn't an object", body: '["Forbidden"]', said: "" },
    { name: "an empty body", body: "", said: "" },
    { name: "only whitespace", body: " \r\n\t", said: "" },
  ])("npm refusing the DELETE with $name is refused naming the DELETE, its status and npm's own words", async ({ body, said }) => {
    expect(await remove('{"_rev":"1-a","versions":{"1.0.0":{}}}', text(body, 403))).toEqual({ status: "refused", reason: `${DELETE_REFUSED}${said}` });
  });

  test("npm's words past 300 characters are cut", async () => {
    const words = `${"a".repeat(299)}bcd`;
    expect(await remove('{"_rev":"1-a","versions":{"1.0.0":{}}}', text(`{"error":"${words}"}`, 403))).toEqual({
      status: "refused",
      reason: `${DELETE_REFUSED}, saying "${"a".repeat(299)}b…"`,
    });
  });

  test("npm refusing the read of the revision is refused naming the GET, and deletes nothing", async () => {
    answer = () => text('{"error":"Forbidden"}', 403);
    expect(await call("packages:remove", onPackage("site"))).toEqual({
      status: "refused",
      reason: 'npm registry: could not unpublish site (GET ?write=true, reading its revision): it answered 403, saying "Forbidden"',
    });
    expect(sent("DELETE")).toEqual([]);
  });
});

describe("what the component keeps", () => {
  test("answers null for what it has none of", async () => {
    const target = { organization: ORGANIZATION, connection };
    expect(await read("resource:instanceId", { packageName: "site" })).toBeNull();
    expect(await read("resource:packageOwner", { packageName: "site" })).toBeNull();
    expect(await read("resource:packageRecord", { packageName: "site" })).toBeNull();
    expect(await read("resource:passkeyApprovalFor", { packageName: "site" })).toBeNull();
    expect(await read("passkeyReference:forOrganization", { organization: ORGANIZATION })).toBeNull();
    expect(await read("trustData:active", { ...target, owner: "o" })).toBeNull();
    expect(await read("trustData:connectedAccount", { ...target, organization: "other" })).toBeNull();
    expect(await read("trustData:connectedAccount", target)).toEqual({ name: "acme-bot" });
    for (const [name, args] of [
      ["passkeyReference:note", { organization: ORGANIZATION, passkeyId: "a b" }],
      ["resource:release", { packageName: "site", holder: "h" }],
      ["resource:forgetPackage", { packageName: "site", holder: "h" }],
      ["resource:forgetPasskeyApproval", { packageName: "site" }],
    ] as const)
      expect(await write(name, args)).toBeNull();
    expect(await read("passkeyReference:forOrganization", { organization: ORGANIZATION })).toBeNull();
  });

  test("an approval noted again without a passkey id keeps the one it had", async () => {
    const approval = { packageName: "site", pageUrl: "p", pollUrl: "q", reason: "r", rpId: "www.npmjs.com", write: "access" };
    const { packageName, ...answered } = approval;
    await write("resource:rememberPasskeyApproval", approval);
    expect(await read("resource:passkeyApprovalFor", { packageName })).toEqual(answered);
    await write("resource:rememberPasskeyApproval", { ...approval, passkeyId: "k" });
    await write("resource:rememberPasskeyApproval", { ...approval, reason: "again" });
    expect(await read("resource:passkeyApprovalFor", { packageName })).toEqual({ ...answered, reason: "again", passkeyId: "k" });
  });

  test("a package bound before publishers were verified is answered without that key", async () => {
    await t.run(async ({ db }) => {
      await db.insert("packages", { packageName: "site", codeRepositoryId: "1", trustedPublishers: [], lastProvisionedAt: 1 });
    });
    expect(JSON.stringify(await read("resource:packageRecord", { packageName: "site" }))).toBe('{"codeRepositoryId":"1","trustedPublishers":[]}');
    expect(await read("resource:packageOwner", { packageName: "site" })).toBe("1");
  });

  test("a trust request read while a lease stands, saved, and removed", async () => {
    const target = { packageName: "site", repositoryId: "1", repository: { owner: "acme", name: "site" }, environment: "latest" };
    const identity = { organization: ORGANIZATION, connection, owner: "o" };
    const secret = { keyVersion: 1, sealed: "s" };
    await write("connection:allow", {
      organization: ORGANIZATION,
      connection,
      holder: HOLDER,
      grants: [{ resourceType: "package", instance: "site", permission: "publish" }],
    });
    const install = (fields: Readonly<Record<string, unknown>>) =>
      write("trustData:install", { ...identity, targets: [target], account: "acme-bot", expiresAt: Date.now() + 60_000, secret, ...fields });
    expect(await install({ account: "someone" })).toBeNull();
    expect(await install({ organization: "other" })).toBeNull();
    expect(await install({ targets: [target, target], firstRelease: true })).toBeNull();
    const requestId = await install({});
    expect(await install({})).toBeNull();
    // A first release is a request of its own.
    expect(await install({ firstRelease: true })).toBeString();
    expect(await read("trustData:active", identity)).toBe(requestId);
    expect(await read("trustData:active", { ...identity, owner: "someone" })).toBeNull();
    expect(await write("trustData:lock", { ...identity, firstRelease: true, requestId, leaseId: "a" })).toBeNull();
    expect(await write("trustData:lock", { ...identity, requestId, leaseId: "a" })).toMatchObject({ locked: true, row: { owner: "o" } });
    expect(await write("trustData:lock", { ...identity, requestId, leaseId: "b" })).toEqual({ locked: false, account: "acme-bot", count: 1 });
    expect(await write("trustData:save", { requestId, leaseId: "b", secret })).toBe(false);
    expect(await write("trustData:save", { requestId, leaseId: "a", secret: { keyVersion: 1, sealed: "t" } })).toBe(true);
    const rows = await t.run(async ({ db }) => db.query("trustRequests").withIndex("by_creation_time").take(256));
    // Saving ends the lease: its key is gone from the row.
    expect(rows.filter((row) => row._id === requestId).map((row) => Object.keys(row).sort())).toEqual([
      ["_creationTime", "_id", "account", "connection", "expiresAt", "organization", "owner", "secret", "targets"],
    ]);
    // Not yet: it hasn't expired, and no lease was named.
    expect(await write("trustData:remove", { requestId })).toBeNull();
    expect(await write("trustData:remove", { requestId, leaseId: "a" })).toBeNull();
    await write("trustData:lock", { ...identity, requestId, leaseId: "c" });
    expect(await write("trustData:record", { requestId, leaseId: "b", target })).toBe(false);
    expect(await write("trustData:record", { requestId, leaseId: "c", target })).toBe(true);
    expect(await read("trustData:targets", { organization: ORGANIZATION, connection, targets: [target] })).toMatchObject([{ verified: true }]);
    expect(await write("trustData:remove", { requestId, leaseId: "c" })).toMatchObject({ owner: "o" });
  });
});

describe("npm's security-key page", () => {
  const signature = new Uint8Array(64).fill(1);
  const answerPage = async (request: string, context: string, reply = '{"ok":true}') => {
    const forms: Array<Request> = [];
    const posted: Array<string> = [];
    const page = `<script>window.__context__ = {"headerName":"x-h","hash":"m","context":{"publicKeyCredentialRequestOptions":{"challenge":"AAAAAAAAAAAAAAAAAAAAAA"${request}},"csrftoken":"c","action":"/post"${context}}}</script>`;
    const result = await approveNpmSecurityKey({
      pageUrl: "https://www.npmjs.com/auth",
      sign: async () => ({
        credentialId: "key",
        clientDataJSON: new Uint8Array([1]),
        authenticatorData: new Uint8Array([2]),
        signature,
      }),
      fetch: npmSite(
        () => text(page),
        (form) => {
          forms.push(form);
          return text(reply);
        },
      ),
    });
    for (const form of forms) posted.push(await form.text());
    return { result, posted };
  };
  const SUBMITTED = { status: "submitted" as const };
  const FLAGS = ',"isTfaEscalation":true,"isNewPublishAuthEscalation":false,"isNewPasswordResetFlowEscalation":null,"originalUrl":"/o"';

  test("is answered with only the fields it has, and a null user handle", async () => {
    const [bare, full] = [await answerPage("", ""), await answerPage(',"rpId":"www.npmjs.com","allowCredentials":[{"id":"key"}]', FLAGS)];
    expect([bare.result, full.result]).toEqual([SUBMITTED, SUBMITTED]);
    const shape = (bodies: ReadonlyArray<string>) => bodies.join("|").replace(/"webAuthnAssertion":\{.*?"userHandle"/, '"webAuthnAssertion":{…"userHandle"');
    const rest = '"webAuthnAssertion":{…"userHandle":null},"clientExtensionResults":{}},"didOptForCooldown":false,';
    expect(shape(bare.posted)).toBe(`{"formName":"webauthn",${rest}"csrftoken":"c","errorCount":0}`);
    expect(shape(full.posted)).toBe(
      `{"formName":"webauthn","isTfaEscalation":true,"isNewPublishAuthEscalation":false,${rest}"originalUrl":"/o","csrftoken":"c","errorCount":0}`,
    );
  });

  test.each([
    { name: "null keys", request: ',"allowCredentials":null', context: "" },
    { name: "a key without an id", request: ',"allowCredentials":[{}]', context: "" },
    { name: "a null key", request: ',"allowCredentials":[null]', context: "" },
    { name: "a null action", request: "", context: ',"action":null' },
    { name: "an empty form token", request: "", context: ',"csrftoken":""' },
  ])("with $name has no ceremony, and nothing is posted", async ({ request, context }) => {
    const { result, posted } = await answerPage(request, context);
    expect(result).toEqual({ status: "unavailable", reason: "npm's security-key page has no WebAuthn ceremony" });
    expect(posted).toEqual([]);
  });

  test("lists keys, and only one of them answers it", async () => {
    expect((await answerPage(',"allowCredentials":[]', "")).result).toEqual({ status: "unavailable", reason: "npm asked for a different security key" });
  });

  test.each([
    { reply: "null", accepted: true },
    { reply: "[]", accepted: true },
    { reply: '{"errorCount":null}', accepted: true },
    { reply: '{"errorCount":0}', accepted: true },
    { reply: '{"errorCount":2}', accepted: false },
    { reply: "not json", accepted: false },
  ])("counts $reply as accepted: $accepted", async ({ reply, accepted }) => {
    expect((await answerPage("", "", reply)).result.status).toBe(accepted ? "submitted" : "unavailable");
  });
});
