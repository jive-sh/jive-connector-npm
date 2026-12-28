import { afterEach, beforeEach, expect, test } from "bun:test";
import { convexTest, type TestConvex } from "convex-test";
import { makeFunctionReference } from "convex/server";
import { Array as Arr, Option, Schema } from "effect";
import * as connectionModule from "../src/component/connection";
import * as passkeyReference from "../src/component/passkeyReference";
import * as resource from "../src/component/resource";
import schema from "../src/component/schema";
import * as trustData from "../src/component/trustData";
import * as trustSetup from "../src/component/trustSetup";
import type { TrustSetupReply, TrustTarget } from "../src/component/trustState";
import { NPM_RP_ID } from "../src/npmSecurityKey";
import { connectionKey, NO_END, withEnvironment } from "./environment";
import { at, bearerOf, bodyOf, empty, headerOf, json, segmentsOf } from "./json";
import { Approvals, makePasskey, withNpmSite, type Passkey } from "./passkey";

const ACCOUNT = "fixture-maintainer";
const ORGANIZATION = "fixture-org";
const TOKEN = "npm-test-session-token";
const APPROVE_PAGE = "https://www.npmjs.com/auth/cli/approve";

type Args = Readonly<Record<string, unknown>>;
let t: TestConvex<typeof schema>;
const poll = (args: Args) => t.action(makeFunctionReference<"action", Args, TrustSetupReply>("trustSetup:poll"), args);
const start = (args: Args) => t.action(makeFunctionReference<"action", Args, TrustSetupReply>("trustSetup:start"), args);
/** Starts a request that must come to npm's sign-in link. */
const startWaiting = async (args: Args) => {
  const reply = await start(args);
  if (reply.status !== "waiting") throw new Error(`expected npm's link, got ${JSON.stringify(reply)}`);
  return reply;
};
const targets = (args: Args) => t.query(makeFunctionReference<"query", Args, ReadonlyArray<unknown>>("trustData:targets"), args);
const enroll = (args: Args) => t.mutation(makeFunctionReference<"mutation", Args, number>("trustData:ensureAuditedGrants"), args);

/** This test's clock, moved on by hand: npm's pages are polled no sooner than every few seconds. */
const now = Date.now;
let elapsed = 0;

beforeEach(() => {
  elapsed = 0;
  Date.now = () => now() + elapsed;
});
afterEach(() => {
  Date.now = now;
});

const targetOf = (packageName: string, repositoryId: string): TrustTarget => ({
  packageName,
  repositoryId,
  repository: { owner: "fixture", name: packageName },
  environment: "latest",
});
const convexWith = (maybePasskey: Option.Option<Passkey>) =>
  convexTest(schema, {
    "/convex/_generated/api.js": async () => ({}),
    "/convex/connection.ts": async () => connectionModule,
    "/convex/passkeyReference.ts": async () => passkeyReference,
    "/convex/resource.ts": async () => resource,
    "/convex/trustData.ts": async () => trustData,
    "/convex/trustSetup.ts": async () => trustSetup,
    ...Option.match(maybePasskey, { onNone: () => ({}), onSome: ({ functions }) => ({ "/convex/keys.ts": async () => functions }) }),
  });
/** The organization's npm account, on which each target's repository may publish its package. */
const connectionFor = (granted: ReadonlyArray<TrustTarget>) =>
  t.run(async ({ db }) => {
    const id = await db.insert("connections", {
      organization: ORGANIZATION,
      account: { id: ACCOUNT, name: ACCOUNT },
      system: "npm",
      reach: ["*"],
      sealed: "unused",
      keyVersion: 1,
      ...NO_END,
      refreshable: false,
      refreshLockedUntil: 0,
      connectedAt: Date.now(),
    });
    for (const target of granted)
      await db.insert("grants", {
        connection: id,
        holder: `repository:${target.repositoryId}`,
        resourceType: "package",
        permission: "publish",
        instance: target.packageName,
        names: "resource",
      });
    return id;
  });

const Publisher = Schema.Struct({
  type: Schema.String,
  claims: Schema.Struct({ repository: Schema.String, workflow_ref: Schema.Struct({ file: Schema.String }), environment: Schema.String }),
  permissions: Schema.Array(Schema.String),
});
const Placeholder = Schema.Struct({ name: Schema.String, "dist-tags": Schema.Struct({ latest: Schema.String }) });
const listedTrust = (configured: ReadonlyMap<string, unknown>, name: string) => json(Option.toArray(Option.fromUndefinedOr(configured.get(name))));
const publisherOf = (name: string) => ({
  claims: { repository: `fixture/${name}`, workflow_ref: { file: "pipeline.yml" }, environment: "latest" },
  permissions: ["createPackage"],
});

test("the first release has its own approval and publishes the placeholder before verifying its publisher", async () => {
  t = convexWith(Option.none());
  const approved = "npm-one-time-fixture";
  const [first, second] = [targetOf("first", "10"), targetOf("second", "11")];
  const pair = [first, second];
  const bootstrap = targetOf("first-release", "30");
  const existing = { ...bootstrap, packageName: "already-published", repositoryId: "31" };
  const ungranted = { ...first, packageName: "wildcard", repositoryId: "20" };
  const connection = await connectionFor([...pair, bootstrap, existing]);
  await t.run(({ db }) =>
    db.insert("grants", { connection, holder: "repository:20", resourceType: "package", permission: "publish", instance: "*", names: "every" }),
  );
  const configured = new Map<string, unknown>();
  const writes: Array<string> = [];
  let published = false;
  let reusable = false;
  let ended = false;
  const server = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    async fetch(request) {
      const { pathname, origin } = new URL(request.url);
      const body = await request.text();
      const challenge = () => json({ authUrl: APPROVE_PAGE, doneUrl: `${origin}/-/trust-poll` }, 401);
      const isApproved = Option.contains(headerOf(request, "npm-otp"), approved);
      if (pathname === "/-/v1/login") return json({ loginUrl: "https://www.npmjs.com/login", doneUrl: `${origin}/-/login-poll` });
      if (pathname === "/-/login-poll") return json({ token: TOKEN });
      if (pathname === "/-/trust-poll") return json({ token: approved });
      if (request.method === "GET" && (pathname === "/first-release" || pathname === "/already-published")) {
        return published || pathname === "/already-published" ? json({ maintainers: [{ name: ACCOUNT }] }) : empty(404);
      }
      expect(bearerOf(request)).toEqual(Option.some(TOKEN));
      if (pathname === "/-/whoami") return json({ username: ACCOUNT });
      if (request.method === "DELETE" && pathname.startsWith("/-/user/token/")) {
        ended = true;
        return empty(204);
      }
      if (pathname === "/first-release") {
        expect(request.method).toBe("PUT");
        if (!isApproved) return challenge();
        expect(bodyOf(Placeholder, body)).toEqual({ name: bootstrap.packageName, "dist-tags": { latest: "0.0.0" } });
        writes.push("placeholder");
        published = true;
        return json({});
      }
      const segments = segmentsOf(pathname);
      if (segments.length !== 4 || at(segments, 3) !== "trust") throw new Error("Unexpected request");
      const name = at(segments, 2);
      if (request.method === "GET") return listedTrust(configured, name);
      if (!reusable && !isApproved) return challenge();
      reusable = true;
      for (const publisher of bodyOf(Schema.Array(Publisher), body)) configured.set(name, { id: name, ...publisher });
      writes.push(name);
      return json([]);
    },
  });

  const identity = { connection, organization: ORGANIZATION, owner: "jive-owner" };
  const scope = { organization: ORGANIZATION, connection };
  /** Polls until the request ends, and counts how often it waited on npm's security-key page. */
  const pollToEnd = async (args: Args, onChallenge: () => void) => {
    let reply = await poll(args);
    for (let step = 0; step < 12 && reply.status !== "done" && reply.status !== "refused"; step += 1) {
      if (reply.status === "waiting" && reply.url.includes("/auth/")) onChallenge();
      elapsed += 6_000;
      reply = await poll(args);
    }
    return reply;
  };
  try {
    await withEnvironment({ CONNECTION_KEY: connectionKey(1), NPM_REGISTRY_URL: server.url.origin }, async () => {
      expect(await targets({ ...scope, targets: [...pair, ungranted] })).toMatchObject([
        { packageName: "first", verified: false },
        { packageName: "second", verified: false },
      ]);
      expect(await enroll({ ...scope, targets: [first, ungranted] })).toBe(1);
      expect(await enroll({ ...scope, targets: [first, ungranted] })).toBe(0);
      expect(
        await t.run(({ db }) =>
          db
            .query("grants")
            .withIndex("by_connection_and_holder", (q) => q.eq("connection", connection).eq("holder", "repository:20"))
            .take(256),
        ),
      ).toMatchObject([{ instance: "*" }, { instance: "wildcard" }]);
      const begun = await startWaiting({ ...identity, targets: pair });
      expect(begun).toMatchObject({ status: "waiting", count: 2, account: ACCOUNT });
      expect(begun).not.toHaveProperty("token");
      const request = { ...identity, requestId: begun.requestId, permitted: pair };
      expect(await poll({ ...request, owner: "other" })).toMatchObject({ status: "refused" });
      expect(await start({ ...identity, firstRelease: true, targets: pair })).toMatchObject({ status: "refused" });
      const release = await startWaiting({ ...identity, firstRelease: true, targets: [bootstrap] });
      expect(release).toMatchObject({ status: "waiting", count: 1, account: ACCOUNT });
      const releaseRequest = { ...identity, requestId: release.requestId, permitted: [bootstrap] };
      expect(await poll(releaseRequest)).toMatchObject({ status: "refused" });
      expect(await poll({ ...request, firstRelease: true })).toMatchObject({ status: "refused" });

      elapsed += 6_000;
      let challenges = 0;
      expect(
        await pollToEnd(request, () => {
          challenges += 1;
        }),
      ).toEqual({ status: "done" });
      expect(challenges).toBe(1);
      expect(ended).toBe(true);
      expect(writes).toEqual(["first", "second"]);
      expect(configured.get("first")).toMatchObject(publisherOf("first"));
      expect(await targets({ ...scope, targets: pair })).toMatchObject([{ verified: true }, { verified: true }]);

      let placeholderChallenge = false;
      expect(
        await pollToEnd({ ...releaseRequest, firstRelease: true }, () => {
          placeholderChallenge = !published;
        }),
      ).toEqual({ status: "done" });
      expect(placeholderChallenge).toBe(true);
      expect(writes).toEqual(["first", "second", "placeholder", bootstrap.packageName]);
      expect(configured.get(bootstrap.packageName)).toMatchObject(publisherOf("first-release"));
      expect(await targets({ ...scope, targets: [bootstrap] })).toMatchObject([{ verified: true }]);

      const again = await startWaiting({ ...identity, firstRelease: true, targets: [existing] });
      elapsed += 6_000;
      const existingRequest = { ...identity, requestId: again.requestId, permitted: [existing], firstRelease: true };
      expect(await poll(existingRequest)).toMatchObject({ status: "working" });
      elapsed += 6_000;
      expect(await poll(existingRequest)).toMatchObject({ status: "refused", reason: expect.stringContaining("already exists") });
      expect(writes).toEqual(["first", "second", "placeholder", bootstrap.packageName]);
      expect(await t.run(({ db }) => db.query("trustRequests").withIndex("by_creation_time").take(256))).toEqual([]);
    });
  } finally {
    await server.stop(true);
  }
});

test("setting up again while an earlier npm sign-in is still recorded gives a new link that survives its sign-in", async () => {
  t = convexWith(Option.none());
  const target = targetOf("fixture", "10");
  const connection = await connectionFor([target]);
  // npm's browser login as registry.npmjs.org answers it: each login is a session; its done URL answers 202 with
  // retry-after until someone signs in, then 200 with the token once, then 404 (as for any unknown session). npm forgets
  // a login nobody signed in to after 5 minutes (measured 2026-12-22: 202 until 300 s, then 404).
  const sessions = new Map<string, { readonly startedAt: number; signedIn: boolean; collected: boolean }>();
  const server = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    fetch(request) {
      const { pathname, origin, searchParams } = new URL(request.url);
      if (request.method === "POST" && pathname === "/-/v1/login") {
        const id = crypto.randomUUID();
        sessions.set(id, { startedAt: Date.now(), signedIn: false, collected: false });
        return json({ loginUrl: `https://www.npmjs.com/login?next=/login/cli/${id}`, doneUrl: `${origin}/-/v1/done?sessionId=${id}` });
      }
      if (request.method === "GET" && pathname === "/-/v1/done") {
        const maybeSession = Option.filter(
          Option.flatMap(Option.fromNullOr(searchParams.get("sessionId")), (id) => Option.fromUndefinedOr(sessions.get(id))),
          ({ collected, signedIn, startedAt }) => !collected && (signedIn || Date.now() - startedAt < 5 * 60_000),
        );
        if (Option.isNone(maybeSession)) return json({ message: "not found" }, 404);
        const session = maybeSession.value;
        if (!session.signedIn) return empty(202, { "retry-after": "3" });
        session.collected = true;
        return json({ token: "npm_fixture_session_token" });
      }
      if (pathname === "/-/whoami") return json({ username: ACCOUNT });
      if (pathname === `/-/package/${target.packageName}/trust`) return json([]);
      return empty(404);
    },
  });
  const identity = { connection, organization: ORGANIZATION, owner: "jive-owner" };
  const signInAt = (link: string) => {
    const session = Option.getOrThrowWith(
      Option.fromUndefinedOr(sessions.get(link.slice(link.lastIndexOf("/") + 1))),
      () => new Error("The link is no npm login"),
    );
    session.signedIn = true;
  };
  try {
    await withEnvironment({ CONNECTION_KEY: connectionKey(1), NPM_REGISTRY_URL: server.url.origin }, async () => {
      const first = await startWaiting({ ...identity, targets: [target] });
      // The page that showed the first link was reloaded, so nothing polled it. Six minutes later the owner taps Set up again.
      elapsed += 6 * 60_000;
      const again = await start({ ...identity, targets: [target] });
      if (again.status !== "waiting" && again.status !== "working") throw new Error(`Expected an approval, got ${JSON.stringify(again)}`);
      const request = { ...identity, requestId: again.requestId, permitted: [target] };
      // The panel shows the link of the latest waiting reply, as the app does.
      let shown: TrustSetupReply = again;
      while (shown.status === "working") {
        elapsed += 6_000;
        shown = await poll(request);
      }
      if (shown.status !== "waiting") throw new Error(`Expected the npm link, got ${JSON.stringify(shown)}`);
      expect(shown.url).not.toBe(first.url);
      signInAt(shown.url);
      elapsed += 30_000;
      expect(await poll(request)).toMatchObject({ status: "working" });
      // Once signed in, tapping again resumes the same request and starts no new npm login.
      const logins = sessions.size;
      expect(await start({ ...identity, targets: [target] })).toMatchObject({ requestId: again.requestId });
      expect(sessions.size).toBe(logins);
    });
  } finally {
    await server.stop(true);
  }
});

test("a connection whose sign-in checked only organizations can't start package trust or seed publish grants", async () => {
  t = convexWith(Option.none());
  const connection = await t.run(({ db }) =>
    db.insert("connections", {
      organization: ORGANIZATION,
      system: "npm",
      account: { id: "owner", name: "owner" },
      reach: ["*"],
      sealed: "unused",
      keyVersion: 1,
      ...NO_END,
      refreshable: false,
      refreshLockedUntil: 0,
      connectedAt: Date.now(),
      resources: [{ provider: "package-registry", resourceType: "organization" }],
    }),
  );
  const args = { organization: ORGANIZATION, connection, targets: [targetOf("fixture", "10")] };
  const account: unknown = await t.query(makeFunctionReference<"query">("trustData:connectedAccount"), { organization: ORGANIZATION, connection });
  expect(account).toBeNull();
  expect(await targets(args)).toEqual([]);
  await expect(enroll(args)).rejects.toThrow("The audited npm package grants are unavailable.");
});

test("trustSetup automatically approves npm 2FA via the internal org signer handle and records connection verification", async () => {
  const passkey = await makePasskey("org-trust-passkey-1");
  const approvals = new Approvals(passkey);
  t = convexWith(Option.some(passkey));
  const target = targetOf("auto-trusted", "40");
  const connection = await connectionFor([target]);
  const configured = new Map<string, unknown>();
  let published = false;
  const server = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    async fetch(request) {
      const url = new URL(request.url);
      const { pathname, origin } = url;
      const body = await request.text();
      const maybeApproval = await approvals.answer(request.method, url, body);
      if (Option.isSome(maybeApproval)) return maybeApproval.value;
      if (pathname === "/-/v1/login") return json({ loginUrl: "https://www.npmjs.com/login", doneUrl: `${origin}/-/login-poll` });
      if (pathname === "/-/login-poll") return json({ token: TOKEN });
      if (pathname === "/-/whoami") return json({ username: ACCOUNT });
      if (request.method === "DELETE" && pathname.startsWith("/-/user/token/")) return empty(204);
      if (pathname === "/auto-trusted" && request.method === "GET") return published ? json({ maintainers: [{ name: ACCOUNT }] }) : empty(404);
      if (pathname === "/-/package/auto-trusted/trust" && request.method === "GET") return listedTrust(configured, "auto-trusted");
      if (!approvals.admits(headerOf(request, "npm-otp"))) return approvals.challenge(origin);
      if (pathname === "/auto-trusted" && request.method === "PUT") {
        published = true;
        return json({});
      }
      if (pathname !== "/-/package/auto-trusted/trust") return empty(404);
      for (const publisher of bodyOf(Schema.Array(Publisher), body)) configured.set("auto-trusted", { id: "auto-trusted", ...publisher });
      return json([]);
    },
  });
  const identity = { connection, organization: ORGANIZATION, owner: "jive-owner", firstRelease: true };
  try {
    await withNpmSite(server.url.origin, () =>
      withEnvironment({ CONNECTION_KEY: connectionKey(2), NPM_REGISTRY_URL: server.url.origin }, async () => {
        const signer = await t.action(makeFunctionReference<"action", Record<string, never>, string>("keys:handle"), {});
        await t.mutation(makeFunctionReference<"mutation">("connection:configurePasskeySigner"), {
          organization: ORGANIZATION,
          signer,
          key: "npm-connector-key",
        });
        const begun = await startWaiting({ ...identity, targets: [target] });
        const request = { ...identity, requestId: begun.requestId, permitted: [target] };
        const statuses: Array<string> = [];
        let reply: TrustSetupReply = begun;
        for (let step = 0; step < 10 && reply.status !== "done" && reply.status !== "refused"; step += 1) {
          elapsed += 6_000;
          reply = await poll(request);
          statuses.push(reply.status);
        }
        expect(reply).toEqual({ status: "done" });
        // Never waiting: the organization's passkey answered each of npm's pages.
        expect(statuses).not.toContain("waiting");
        expect(passkey.asked.map(({ rpId }) => rpId)).toEqual([NPM_RP_ID, NPM_RP_ID]);
        expect(published).toBe(true);
        expect(configured.get("auto-trusted")).toMatchObject(publisherOf("auto-trusted"));
        // npm approving a page the passkey answered proves this account's setup step.
        const accounts: ReadonlyArray<unknown> = await t.query(makeFunctionReference<"query">("connection:forOrganization"), { organization: ORGANIZATION });
        expect(Arr.head(accounts)).toEqual(
          Option.some(
            expect.objectContaining({
              connection,
              status: { _tag: "Connected" },
              setup: [expect.objectContaining({ step: "passkey", completedAt: expect.any(Number) })],
            }),
          ),
        );
      }),
    );
  } finally {
    await server.stop(true);
  }
});
