import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { Option, Record, Schema } from "effect";
import { npmBlob } from "../src/blob";
import { at, bearerOf, bodyOf, empty, headerOf, json, segmentsOf } from "./json";
import { convex, pushRegistryApp } from "./registry-app";

/**
 * Calls the connector's functions in the example app on a local Convex backend (`registry-app.ts`), so they run where an
 * installing app runs them: inside Convex's runtime. The registry is a fake served by this process, and the app's backend is
 * on this machine.
 */

const TOKEN = "fake-token";
const USERNAME = "jive-test-account";
const ORGANIZATION = "npm-connector-example";
const SOMEONE_ELSES = "maintained-by-someone-else";
const TIMEOUT = 2 * 60 * 1000;
/** How long the sign-in lasts: longer than this test. */
const SESSION_MS = 60 * 60 * 1000;

/** Everything `convex run` printed, across calls, to check the account token never reaches a log. */
const printed: Array<string> = [];

/** Runs one of the component's functions, public or internal, and answers what it answered. */
async function run(name: string, args: Readonly<Record<string, unknown>>): Promise<unknown> {
  const { exitCode, stdout, stderr } = await convex(["run", "--component", "packageRegistryNpm", name, JSON.stringify(args)]);
  printed.push(stdout, stderr);
  expect(exitCode, stderr).toBe(0);
  return stdout.trim() === "" ? "nothing" : JSON.parse(stdout);
}

const Publisher = Schema.Struct({
  type: Schema.String,
  claims: Schema.Struct({ repository: Schema.String, workflow_ref: Schema.Struct({ file: Schema.String }), environment: Schema.String }),
  permissions: Schema.Array(Schema.String),
});
interface TrustConfig {
  readonly id: string;
  readonly type: string;
  readonly claims: unknown;
  readonly permissions: unknown;
}
/** What `npm publish` sends, as far as the test reads it. */
const Published = Schema.Struct({
  access: Schema.String,
  "dist-tags": Schema.Record(Schema.String, Schema.String),
  versions: Schema.Record(Schema.String, Schema.Struct({ dist: Schema.Struct({ integrity: Schema.String, shasum: Schema.String }) })),
  _attachments: Schema.Record(Schema.String, Schema.Struct({ data: Schema.String, length: Schema.Number })),
});

/** What the fake registry was sent, and what it holds. */
const registry = {
  maintainers: new Map<string, ReadonlyArray<string>>([[SOMEONE_ELSES, ["someone-else"]]]),
  /** Per package, the trust configuration ids its versions were published through. */
  publishedThrough: new Map<string, ReadonlyArray<string>>(),
  publishes: new Map<string, string>(),
  trust: new Map<string, ReadonlyArray<TrustConfig>>(),
  trustRequests: new Array<unknown>(),
  deletes: new Array<string>(),
  oneTimePasswordsSeen: new Array<string>(),
  /** A guarded write returns npm's security-key page. Set false only to assert a write npm accepts with no key. */
  securityKeyRequired: true,
  nextTrustId: 1,
};
const trustOf = (name: string): ReadonlyArray<TrustConfig> => Option.getOrElse(Option.fromUndefinedOr(registry.trust.get(name)), () => []);

/** npm's answer when a write must be answered with the account's security key: the page and its done address, and no one-time-password header. */
const secondFactorChallenge = () =>
  json({ authUrl: "https://www.npmjs.com/auth/cli/approve-1", doneUrl: "https://registry.npmjs.org/-/v1/done?authId=1" }, 401);

function packument(name: string): Response {
  const maybeMaintainers = Option.fromUndefinedOr(registry.maintainers.get(name));
  if (Option.isNone(maybeMaintainers)) return json({ error: "Not found" }, 404);
  const through = Option.getOrElse(Option.fromUndefinedOr(registry.publishedThrough.get(name)), () => []);
  const versions = Object.fromEntries(
    through.map((id, index) => [`1.0.${index}`, { _npmUser: { name: "GitHub Actions", trustedPublisher: { id: "github", oidcConfigId: id } } }]),
  );
  return json({ name, maintainers: maybeMaintainers.value.map((maintainer) => ({ name: maintainer })), "dist-tags": {}, versions });
}

/** npm's trusted publishers of one package: listed, added, or removed by id. */
function trust(method: string, name: string, segments: ReadonlyArray<string>, body: string): Response {
  if (method === "GET") return json(trustOf(name));
  if (registry.securityKeyRequired) return secondFactorChallenge();
  if (method === "DELETE") {
    const id = at(segments, 4);
    registry.deletes.push(id);
    if (!trustOf(name).some((config) => config.id === id)) return json({ error: "Not found" }, 404);
    registry.trust.set(
      name,
      trustOf(name).filter((config) => config.id !== id),
    );
    return empty(204);
  }
  const sent = bodyOf(Schema.Array(Publisher), body);
  registry.trustRequests.push(sent);
  registry.trust.set(name, [...trustOf(name), ...sent.map((publisher) => ({ id: `trust-${registry.nextTrustId++}`, ...publisher }))]);
  return json(sent);
}

async function answer(request: Request): Promise<Response> {
  const segments = segmentsOf(new URL(request.url).pathname);
  const body = await request.text();
  registry.oneTimePasswordsSeen.push(...Option.toArray(headerOf(request, "npm-otp")));
  const isAuthorized = Option.contains(bearerOf(request), TOKEN);
  if (request.method === "GET" && segments.length === 1) return packument(at(segments, 0));
  if (!isAuthorized) return new Response("Unauthorized", { status: 401 });
  if (segments.join("/") === "-/whoami") return json({ username: USERNAME });
  if (segments.join("/").startsWith("-/package/") && at(segments, 3) === "visibility") return json({ [at(segments, 2)]: "public" });
  if (segments.join("/").startsWith("-/package/") && at(segments, 3) === "access" && request.method === "POST") {
    return registry.securityKeyRequired ? secondFactorChallenge() : json({ ok: true });
  }
  if (segments.join("/").startsWith("-/package/") && at(segments, 3) === "trust") return trust(request.method, at(segments, 2), segments, body);
  if (request.method !== "PUT" || segments.length !== 1) return new Response("Not found", { status: 404 });
  if (registry.securityKeyRequired) return secondFactorChallenge();
  registry.publishes.set(at(segments, 0), body);
  registry.maintainers.set(at(segments, 0), [USERNAME]);
  return json({ ok: true });
}

const serve = () => Bun.serve({ hostname: "127.0.0.1", port: 0, fetch: answer });
let server: ReturnType<typeof serve>;
let connection: string;

beforeAll(async () => {
  server = serve();
  await pushRegistryApp({ NPM_REGISTRY_URL: server.url.origin, CONNECTION_KEY: `1:${Buffer.alloc(32, 7).toString("base64")}` });
  // A test can't approve npm's browser login, so it stores its token the way the device sign-in stores that login's session.
  const blob = npmBlob({ token: TOKEN, endable: false, maybeSessionExpiresAt: Option.some(Date.now() + SESSION_MS), maybePasskeyId: Option.none() });
  const connected = await run("connection:connect", {
    organization: ORGANIZATION,
    reach: ["*"],
    requested: [{ provider: "package-registry", resourceType: "package" }],
    blob,
  });
  ({ connection } = Schema.decodeUnknownSync(Schema.Struct({ status: Schema.Literal("connected"), connection: Schema.String }))(connected));
}, TIMEOUT);

afterAll(async () => {
  await server.stop(true);
});

describe("packages.setup, against a fake registry", () => {
  const DEPLOY_SETUP_HOLDER = "organization:deploy-setup:550e8400-e29b-41d4-a716-446655440000";
  let setupGranted = false;
  /** Asks for the package via deploy-time setup, with a publisher for jive-sh/example's pipeline.yml in `latest`. */
  const ensure = async (packageName: string, codeRepositoryId: string) => {
    if (!setupGranted) {
      await run("connection:allow", {
        organization: ORGANIZATION,
        connection,
        holder: DEPLOY_SETUP_HOLDER,
        grants: [{ resourceType: "package", instance: "*", permission: "administer" }],
      });
      setupGranted = true;
    }
    return await run("packages:setup", {
      connection,
      caller: { organization: ORGANIZATION, holder: DEPLOY_SETUP_HOLDER },
      id: packageName,
      repository: {
        provider: "git-host",
        resourceType: "repository",
        id: "jive-sh/example",
        system: "github",
        parts: { organization: "jive-sh", name: "example" },
        immutableId: codeRepositoryId,
      },
    });
  };
  const ready = (name: string) => ({ status: "ready", resource: expect.objectContaining({ id: name, name }) });
  /** A package the account maintains, with that publisher already registered. */
  function maintainedWithPublisher(packageName: string, id: string) {
    registry.maintainers.set(packageName, [USERNAME]);
    registry.trust.set(packageName, [
      {
        id,
        type: "github",
        claims: { repository: "jive-sh/example", workflow_ref: { file: "pipeline.yml" }, environment: "latest" },
        permissions: ["createPackage"],
      },
    ]);
  }
  /** The same, and a version was published through it. */
  function publishedThrough(packageName: string, id: string) {
    maintainedWithPublisher(packageName, id);
    registry.publishedThrough.set(packageName, [id]);
  }

  test(
    "a new package answers passkeyApproval with npm's page, publishing nothing, and releases its claim",
    async () => {
      const packageName = "@jive-sh/ensure-new";
      const passkeyApproval = {
        status: "passkeyApproval",
        reason: `npm asks for its security key to publish ${packageName}'s placeholder`,
        url: "https://www.npmjs.com/auth/cli/approve-1",
        rpId: "www.npmjs.com",
      };
      expect(await ensure(packageName, "1001")).toEqual(passkeyApproval);
      // Not inProgress: the first call released its claim.
      expect(await ensure(packageName, "1001")).toEqual(passkeyApproval);
      expect(registry.publishes.has(packageName)).toBe(false);
    },
    TIMEOUT,
  );

  test(
    "a new package becomes ready when npm does not ask for the security key, and no npm-otp is sent",
    async () => {
      const packageName = "@jive-sh/ensure-answered";
      registry.securityKeyRequired = false;
      expect(await ensure(packageName, "1002")).toEqual(ready(packageName));
      const document = bodyOf(Published, Option.getOrThrow(Option.fromUndefinedOr(registry.publishes.get(packageName))));
      expect(document["dist-tags"]).toEqual({ latest: "0.0.0" });
      expect(document.access).toBe("public");
      const attachment = Option.getOrThrow(Record.get(document._attachments, `${packageName}-0.0.0.tgz`));
      const tarball = Buffer.from(attachment.data, "base64");
      expect(attachment.length).toBe(tarball.length);
      const { dist } = Option.getOrThrow(Record.get(document.versions, "0.0.0"));
      expect(dist.integrity).toBe(`sha512-${createHash("sha512").update(tarball).digest("base64")}`);
      expect(dist.shasum).toBe(createHash("sha1").update(tarball).digest("hex"));
      const untar = Bun.spawnSync(["tar", "-xzOf", "-", "package/package.json"], { stdin: tarball, stderr: "pipe" });
      expect(untar.exitCode, untar.stderr.toString()).toBe(0);
      expect(JSON.parse(untar.stdout.toString())).toMatchObject({ name: packageName, version: "0.0.0" });
      expect(registry.trustRequests).toContainEqual([
        {
          type: "github",
          claims: { repository: "jive-sh/example", workflow_ref: { file: "pipeline.yml" }, environment: "latest" },
          permissions: ["createPackage"],
        },
      ]);
      expect(registry.oneTimePasswordsSeen).toEqual([]);
      registry.securityKeyRequired = true;
    },
    TIMEOUT,
  );

  test(
    "a package whose publisher for the caller has published is ready with no write, with the same instanceId every time",
    async () => {
      const packageName = "ensure-ready";
      publishedThrough(packageName, "trust-ready");
      const trustRequests = registry.trustRequests.length;
      expect(await ensure(packageName, "1001")).toEqual(ready(packageName));
      const instanceId = await run("resource:instanceId", { packageName });
      expect(instanceId).toBeString();
      expect(await ensure(packageName, "1001")).toEqual(ready(packageName));
      expect(await run("resource:instanceId", { packageName })).toBe(instanceId);
      expect(registry.trustRequests).toHaveLength(trustRequests);
    },
    TIMEOUT,
  );

  test(
    "the package is bound to the code repository that provisioned it; another is refused before npm is asked",
    async () => {
      expect(await ensure("ensure-ready", "1003")).toEqual({ status: "refused", reason: "ensure-ready is provisioned for another code repository" });
    },
    TIMEOUT,
  );

  test(
    "the packages of the code repositories asked for are listed, each once, and no other repository's",
    async () => {
      for (const { packageName, codeRepositoryId } of [
        { packageName: "list-first", codeRepositoryId: "2001" },
        { packageName: "list-second", codeRepositoryId: "2001" },
        { packageName: "list-third", codeRepositoryId: "2002" },
        { packageName: "list-elsewhere", codeRepositoryId: "2003" },
      ]) {
        publishedThrough(packageName, `trust-${packageName}`);
        expect(await ensure(packageName, codeRepositoryId)).toEqual(ready(packageName));
      }
      const listed = await run("resource:packagesOfCodeRepositories", {
        codeRepositoryIds: ["2001", "2002", "2001", "2099"],
      });
      const packages = Schema.decodeUnknownSync(
        Schema.Array(Schema.Struct({ packageName: Schema.String, codeRepositoryId: Schema.String, lastProvisionedAt: Schema.Number })),
      )(listed);
      expect([...packages].sort((left, right) => left.packageName.localeCompare(right.packageName))).toEqual([
        { packageName: "list-first", codeRepositoryId: "2001", lastProvisionedAt: expect.any(Number) },
        { packageName: "list-second", codeRepositoryId: "2001", lastProvisionedAt: expect.any(Number) },
        { packageName: "list-third", codeRepositoryId: "2002", lastProvisionedAt: expect.any(Number) },
      ]);
      expect(await run("resource:packagesOfCodeRepositories", { codeRepositoryIds: [] })).toEqual([]);
    },
    TIMEOUT,
  );

  test(
    "a package another npm account maintains is refused",
    async () => {
      expect(await ensure(SOMEONE_ELSES, "1001")).toEqual({
        status: "refused",
        reason: `${SOMEONE_ELSES} exists on npm and the organization's npm account does not maintain it`,
      });
    },
    TIMEOUT,
  );

  test(
    "an unvalidated publisher Jive has no record of registering may have expired, so it is replaced: npm's page for the removal",
    async () => {
      maintainedWithPublisher("ensure-stale", "trust-stale");
      expect(await ensure("ensure-stale", "1001")).toMatchObject({
        status: "passkeyApproval",
        rpId: "www.npmjs.com",
        reason: expect.stringContaining("remove trusted publisher trust-stale from ensure-stale"),
      });
      registry.securityKeyRequired = false;
      try {
        expect(await ensure("ensure-stale", "1001")).toEqual(ready("ensure-stale"));
        expect(registry.deletes).toContain("trust-stale");
        expect(trustOf("ensure-stale").map(({ id }) => id)).toEqual([expect.not.stringContaining("trust-stale")]);
      } finally {
        registry.securityKeyRequired = true;
      }
    },
    TIMEOUT,
  );

  test(
    "while another caller holds the package's claim, the answer is inProgress",
    async () => {
      const claim = { packageName: "ensure-ready", holder: "another-job" };
      expect(await run("resource:claim", { ...claim, expiresInMs: TIMEOUT })).toBe(true);
      expect(await ensure("ensure-ready", "1001")).toEqual({ status: "inProgress", retryAfterSeconds: 10 });
      await run("resource:release", claim);
      expect(await ensure("ensure-ready", "1001")).toEqual(ready("ensure-ready"));
    },
    TIMEOUT,
  );

  test(
    "packages.setup refuses repository holders, and packages.create and publisher updates are refused in Convex's runtime",
    async () => {
      const packageName = "@jive-sh/setup-runtime";
      const repoHolder = "repository:9001";
      await run("connection:allow", {
        organization: ORGANIZATION,
        connection,
        holder: repoHolder,
        grants: [
          { resourceType: "package", instance: packageName, permission: "publish" },
          { resourceType: "package", instance: packageName, permission: "administer" },
        ],
      });
      const repository = {
        provider: "git-host",
        resourceType: "repository",
        id: "jive-sh/example",
        system: "github",
        parts: { organization: "jive-sh", name: "example" },
        immutableId: "9001",
      };
      expect(
        await run("packages:setup", {
          connection,
          caller: { organization: ORGANIZATION, holder: repoHolder },
          id: packageName,
          repository,
        }),
      ).toEqual({ status: "refused", reason: "only the organization's deploy setup may set up a package" });
      expect(
        await run("packages:create", {
          connection,
          caller: { organization: ORGANIZATION, holder: repoHolder },
          spec: {
            name: packageName,
            access: "public",
            publishers: [{ repository: { owner: "jive-sh", name: "example" }, workflowFile: "pipeline.yml", environment: "latest" }],
          },
        }),
      ).toEqual({ status: "refused", reason: "npm packages and trusted publishers are configured only through packages.setup" });
      registry.securityKeyRequired = false;
      try {
        expect(await ensure(packageName, "9001")).toEqual(ready(packageName));
        expect(await run("resource:packagesOfCodeRepositories", { codeRepositoryIds: ["9001"] })).toMatchObject([{ packageName, codeRepositoryId: "9001" }]);
        expect(
          await run("packages:update", {
            connection,
            caller: { organization: ORGANIZATION, holder: repoHolder },
            id: packageName,
            changes: { publishers: [{ repository: { owner: "jive-sh", name: "example" }, workflowFile: "pipeline.yml", environment: "latest" }] },
          }),
        ).toEqual({ status: "refused", reason: "trusted publishers are configured only through packages.setup" });
        expect(
          await run("packages:update", {
            connection,
            caller: { organization: ORGANIZATION, holder: repoHolder },
            id: packageName,
            changes: { access: "restricted" },
          }),
        ).toEqual(ready(packageName));
      } finally {
        registry.securityKeyRequired = true;
      }
    },
    TIMEOUT,
  );
});

test("nothing the calls printed contains the token, and no npm-otp was sent", () => {
  expect(printed.join("\n")).not.toContain(TOKEN);
  expect(registry.oneTimePasswordsSeen).toEqual([]);
});
