import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";

/**
 * Calls the connector's functions through the example app that `jive:cicd:audit` installed it into and pushed to
 * a local Convex backend (dist/audit-app), so it runs as an installing app runs it: inside Convex's runtime. The
 * registry is a fake served by this process. Both the app and the CLI checks require loopback targets.
 */

const APP_DIR = resolve(import.meta.dir, "../dist/audit-app");
const TOKEN = "fake-token";
const USERNAME = "jive-test-account";
const MAINTAINED = "maintained-by-the-account";
const SOMEONE_ELSES = "maintained-by-someone-else";
const TIMEOUT = 2 * 60 * 1000;

async function convex(args: ReadonlyArray<string>) {
  // Async, never spawnSync: the fake registry is served by this process, which must keep answering meanwhile.
  const local = readFileSync(resolve(APP_DIR, ".env.local"), "utf8");
  if (!/^CONVEX_DEPLOYMENT=anonymous:[\w-]+(?:[ \t]+#[^\r\n]*)?\r?$/m.test(local)
    || !/^CONVEX_URL=http:\/\/127\.0\.0\.1:\d+\/?\r?$/m.test(local)) {
    throw new Error("the npm audit requires an anonymous loopback Convex deployment");
  }
  const env = Object.fromEntries(Object.entries(process.env).filter(([name]) => !name.startsWith("CONVEX_")));
  const child = Bun.spawn(["node", resolve(APP_DIR, "node_modules/convex/bin/main.js"), ...args], {
    cwd: APP_DIR, env, stdout: "pipe", stderr: "pipe",
  });
  const [stdout, stderr, exitCode] = await Promise.all([new Response(child.stdout).text(), new Response(child.stderr).text(), child.exited]);
  return { exitCode, stdout, stderr };
}

/** Everything `convex run` printed, across calls, to check the account token never reaches a log. */
const printed: Array<string> = [];

async function call(fn: string, args: Record<string, unknown>) {
  const result = await convex(["run", `example:${fn}`, JSON.stringify(args)]);
  printed.push(result.stdout, result.stderr);
  if (result.exitCode !== 0) return { ok: false as const, error: result.stderr };
  return { ok: true as const, value: JSON.parse(result.stdout) };
}

type TrustConfig = { id: string; type: string; claims: unknown; permissions: unknown };

/** What the fake registry was sent, and what it holds. */
const registry = {
  maintainers: new Map<string, Array<string>>([[MAINTAINED, [USERNAME]], [SOMEONE_ELSES, ["someone-else"]]]),
  /** Per package, the trust configuration ids its versions were published through. */
  publishedThrough: new Map<string, Array<string>>(),
  publishes: [] as Array<{ name: string; document: any }>,
  trust: new Map<string, Array<TrustConfig>>(),
  trustRequests: [] as Array<unknown>,
  deletes: [] as Array<string>,
  oneTimePasswordsSeen: [] as Array<string>,
  /** A guarded write returns npm's security-key page. Set false only to assert a write npm accepts with no key. */
  securityKeyRequired: true,
  nextTrustId: 1,
};

/** npm's answer when a write must be answered with the account's security key: the page and its done address, and no one-time-password header. */
function secondFactorChallenge(): Response {
  return Response.json(
    { authUrl: "https://www.npmjs.com/auth/cli/approve-1", doneUrl: "https://registry.npmjs.org/-/v1/done?authId=1" },
    { status: 401 },
  );
}

function packument(name: string): Response {
  const maintainers = registry.maintainers.get(name);
  if (maintainers === undefined) return Response.json({ error: "Not found" }, { status: 404 });
  const versions = Object.fromEntries((registry.publishedThrough.get(name) ?? []).map((id, index) => [
    `1.0.${index}`,
    { _npmUser: { name: "GitHub Actions", trustedPublisher: { id: "github", oidcConfigId: id } } },
  ]));
  return Response.json({ name, maintainers: maintainers.map((maintainer) => ({ name: maintainer })), "dist-tags": {}, versions });
}

let server: ReturnType<typeof Bun.serve>;

beforeAll(() => {
  server = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    async fetch(request) {
      const url = new URL(request.url);
      const authorized = request.headers.get("authorization") === `Bearer ${TOKEN}`;
      const oneTimePassword = request.headers.get("npm-otp");
      if (oneTimePassword !== null) registry.oneTimePasswordsSeen.push(oneTimePassword);
      const allowed = !registry.securityKeyRequired;

      if (url.pathname === "/-/whoami") {
        return authorized ? Response.json({ username: USERNAME }) : new Response("Unauthorized", { status: 401 });
      }
      const trust = url.pathname.match(/^\/-\/package\/([^/]+)\/trust(?:\/([^/]+))?$/);
      if (trust !== null) {
        const name = decodeURIComponent(trust[1]!);
        if (!authorized) return new Response("Unauthorized", { status: 401 });
        if (request.method === "GET") return Response.json(registry.trust.get(name) ?? []);
        if (!allowed) return secondFactorChallenge();
        const configs = registry.trust.get(name) ?? [];
        if (request.method === "DELETE") {
          const id = decodeURIComponent(trust[2]!);
          registry.deletes.push(id);
          if (!configs.some((config) => config.id === id)) return Response.json({ error: "Not found" }, { status: 404 });
          registry.trust.set(name, configs.filter((config) => config.id !== id));
          return new Response(null, { status: 204 });
        }
        const body = await request.json();
        registry.trustRequests.push(body);
        registry.trust.set(name, [...configs, { id: `trust-${registry.nextTrustId++}`, ...(body as Array<any>)[0] }]);
        return Response.json(body);
      }
      const name = decodeURIComponent(url.pathname.slice(1));
      if (request.method === "GET") return packument(name);
      if (request.method === "PUT") {
        if (!authorized) return new Response("Unauthorized", { status: 401 });
        if (!allowed) return secondFactorChallenge();
        registry.publishes.push({ name, document: await request.json() });
        registry.maintainers.set(name, [USERNAME]);
        return Response.json({ ok: true });
      }
      return new Response("Not found", { status: 404 });
    },
  });
});

afterAll(async () => {
  await server?.stop(true);
});

describe("against a fake registry", () => {
  const account = { token: TOKEN };

  beforeAll(async () => {
    const key = `1:${Buffer.alloc(32, 7).toString("base64")}`;
    for (const { name, value } of [
      { name: "NPM_REGISTRY_URL", value: `http://127.0.0.1:${server.port}` },
      { name: "CONNECTION_KEY", value: key },
    ]) {
      const set = await convex(["env", "set", name, value]);
      expect(set.exitCode, set.stderr).toBe(0);
    }
  }, TIMEOUT);
  describe("resource.ensureInstance", () => {
    const caller = (id: string) => ({ codeRepository: { id, owner: "jive-sh", name: "example" }, environment: "latest", workflowFile: "pipeline.yml" });
    const ensure = (packageName: string, codeRepositoryId: string) => call("ensureInstance", { instance: { packageName }, caller: caller(codeRepositoryId), account });
    /** A package the account maintains, with one publisher for jive-sh/example's pipeline.yml in `latest`. */
    function maintainedWithPublisher(packageName: string, id: string, input: { readonly published: boolean }) {
      registry.maintainers.set(packageName, [USERNAME]);
      registry.trust.set(packageName, [{
        id,
        type: "github",
        claims: { repository: "jive-sh/example", workflow_ref: { file: "pipeline.yml" }, environment: "latest" },
        permissions: ["createPackage"],
      }]);
      if (input.published) registry.publishedThrough.set(packageName, [id]);
    }

    test("a new package answers passkeyApproval with npm's page, publishing nothing, and releases its claim", async () => {
      const packageName = "@jive-sh/ensure-new";
      const publishes = registry.publishes.length;
      const passkeyApproval = {
        ok: true,
        value: {
          status: "passkeyApproval",
          reason: `npm asks for its security key to publish ${packageName}'s placeholder`,
          url: "https://www.npmjs.com/auth/cli/approve-1",
          rpId: "www.npmjs.com",
        },
      };
      expect(await ensure(packageName, "repo-1")).toEqual(passkeyApproval);
      // Not inProgress: the first call released its claim.
      expect(await ensure(packageName, "repo-1")).toEqual(passkeyApproval);
      expect(registry.publishes).toHaveLength(publishes);
    }, TIMEOUT);

    test("a new package becomes ready when npm does not ask for the security key, and no npm-otp is sent", async () => {
      const packageName = "@jive-sh/ensure-answered";
      registry.securityKeyRequired = false;
      const result = await call("ensureInstance", {
        instance: { packageName },
        caller: caller("repo-answered"),
        account,
      });
      expect(result).toMatchObject({ ok: true, value: { status: "ready", instance: { packageName } } });
      const published = registry.publishes.find((publish) => publish.name === packageName);
      expect(published).toBeDefined();
      const { document } = published!;
      expect(document["dist-tags"]).toEqual({ latest: "0.0.0" });
      expect(document.access).toBe("public");
      const attachment = document._attachments[`${packageName}-0.0.0.tgz`];
      const tarball = Buffer.from(attachment.data, "base64");
      expect(attachment.length).toBe(tarball.length);
      const { dist } = document.versions["0.0.0"];
      expect(dist.integrity).toBe(`sha512-${createHash("sha512").update(tarball).digest("base64")}`);
      expect(dist.shasum).toBe(createHash("sha1").update(tarball).digest("hex"));
      const untar = Bun.spawnSync(["tar", "-xzOf", "-", "package/package.json"], { stdin: tarball, stderr: "pipe" });
      expect(untar.exitCode, untar.stderr.toString()).toBe(0);
      expect(JSON.parse(untar.stdout.toString())).toMatchObject({ name: packageName, version: "0.0.0" });
      expect(registry.trustRequests).toContainEqual([{
        type: "github",
        claims: { repository: "jive-sh/example", workflow_ref: { file: "pipeline.yml" }, environment: "latest" },
        permissions: ["createPackage"],
      }]);
      expect(registry.oneTimePasswordsSeen).toEqual([]);
      registry.securityKeyRequired = true;
    }, TIMEOUT);

    test("a package whose publisher for the caller has published is ready with no write, with the same instanceId every time", async () => {
      const packageName = "ensure-ready";
      maintainedWithPublisher(packageName, "trust-ready", { published: true });
      const trustRequests = registry.trustRequests.length;
      const first = await ensure(packageName, "repo-1");
      expect(first).toMatchObject({ ok: true, value: { status: "ready", instance: { packageName } } });
      const instanceId = first.ok ? first.value.instanceId : undefined;
      expect(instanceId).toBeString();
      expect(await ensure(packageName, "repo-1")).toEqual({ ok: true, value: { status: "ready", instanceId, instance: { packageName } } });
      expect(registry.trustRequests).toHaveLength(trustRequests);
    }, TIMEOUT);

    test("the package is bound to the code repository that provisioned it; another is refused before npm is asked", async () => {
      expect(await ensure("ensure-ready", "repo-2"))
        .toEqual({ ok: true, value: { status: "refused", reason: "ensure-ready is provisioned for another code repository" } });
    }, TIMEOUT);

    test("the packages of the code repositories asked for are listed, each once, and no other repository's", async () => {
      for (const { packageName, codeRepositoryId } of [
        { packageName: "list-first", codeRepositoryId: "list-repo-1" },
        { packageName: "list-second", codeRepositoryId: "list-repo-1" },
        { packageName: "list-third", codeRepositoryId: "list-repo-2" },
        { packageName: "list-elsewhere", codeRepositoryId: "list-repo-3" },
      ]) {
        maintainedWithPublisher(packageName, `trust-${packageName}`, { published: true });
        expect(await ensure(packageName, codeRepositoryId)).toMatchObject({ value: { status: "ready" } });
      }
      const listed = await call("packagesOfCodeRepositories", { codeRepositoryIds: ["list-repo-1", "list-repo-2", "list-repo-1", "list-repo-unknown"] });
      expect(listed).toMatchObject({ ok: true });
      const packages = (listed.ok ? listed.value : []) as Array<{ packageName: string }>;
      expect(packages.sort((left, right) => left.packageName.localeCompare(right.packageName))).toEqual([
        { packageName: "list-first", codeRepositoryId: "list-repo-1", lastProvisionedAt: expect.any(Number) },
        { packageName: "list-second", codeRepositoryId: "list-repo-1", lastProvisionedAt: expect.any(Number) },
        { packageName: "list-third", codeRepositoryId: "list-repo-2", lastProvisionedAt: expect.any(Number) },
      ]);
      expect(await call("packagesOfCodeRepositories", { codeRepositoryIds: [] })).toEqual({ ok: true, value: [] });
    }, TIMEOUT);

    test("a package another npm account maintains is refused", async () => {
      expect(await ensure(SOMEONE_ELSES, "repo-1")).toEqual({
        ok: true,
        value: { status: "refused", reason: `${SOMEONE_ELSES} exists on npm and the organization's npm account does not maintain it` },
      });
    }, TIMEOUT);

    test("an unvalidated publisher Jive has no record of registering may have expired, so it is replaced: npm's page for the removal", async () => {
      maintainedWithPublisher("ensure-stale", "trust-stale", { published: false });
      const result = await ensure("ensure-stale", "repo-1");
      expect(result).toMatchObject({ ok: true, value: { status: "passkeyApproval", rpId: "www.npmjs.com", reason: expect.stringContaining("remove trusted publisher trust-stale from ensure-stale") } });
      registry.securityKeyRequired = false;
      try {
        expect(await ensure("ensure-stale", "repo-1")).toMatchObject({ ok: true, value: { status: "ready" } });
        expect(registry.deletes).toContain("trust-stale");
        expect(registry.trust.get("ensure-stale")).toHaveLength(1);
        expect(registry.trust.get("ensure-stale")?.[0]?.id).not.toBe("trust-stale");
      } finally {
        registry.securityKeyRequired = true;
      }
    }, TIMEOUT);

    test("while another caller holds the package's claim, the answer is inProgress", async () => {
      const claimed = await convex(["run", "--component", "packageRegistryNpm", "resource:claim", JSON.stringify({ packageName: "ensure-ready", holder: "another-job", expiresInMs: TIMEOUT })]);
      expect(claimed.exitCode, claimed.stderr).toBe(0);
      expect(await ensure("ensure-ready", "repo-1")).toEqual({ ok: true, value: { status: "inProgress", retryAfterSeconds: 10 } });
      const released = await convex(["run", "--component", "packageRegistryNpm", "resource:release", JSON.stringify({ packageName: "ensure-ready", holder: "another-job" })]);
      expect(released.exitCode, released.stderr).toBe(0);
      expect(await ensure("ensure-ready", "repo-1")).toMatchObject({ ok: true, value: { status: "ready" } });
    }, TIMEOUT);
  });

  test("nothing the calls printed contains the token, and no npm-otp was sent", () => {
    const output = printed.join("\n");
    expect(output).not.toContain(TOKEN);
    expect(registry.oneTimePasswordsSeen).toEqual([]);
  });
});
