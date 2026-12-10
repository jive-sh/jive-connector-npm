import { expect, test } from "bun:test";
import { convexTest } from "convex-test";
import { makeFunctionReference } from "convex/server";
import * as passkeyReference from "../src/component/passkeyReference";
import * as resource from "../src/component/resource";
import schema from "../src/component/schema";
import * as trustData from "../src/component/trustData";
import * as trustSetup from "../src/component/trustSetup";
import type { TrustSetupReply } from "../src/component/trustState";

const runStart = makeFunctionReference<"action", any, TrustSetupReply>("trustSetup:start");
const runPoll = makeFunctionReference<"action", any, TrustSetupReply>("trustSetup:poll");
const list = makeFunctionReference<"query", any, { packageName: string; verified: boolean }[]>("trustData:targets");
const enroll = makeFunctionReference<"mutation", any, number>("trustData:ensureAuditedGrants");

test("the first release has its own approval and publishes the placeholder before verifying its publisher", async () => {
  const t = convexTest(schema, {
    "/convex/_generated/api.js": async () => ({}),
    "/convex/passkeyReference.ts": async () => passkeyReference,
    "/convex/resource.ts": async () => resource,
    "/convex/trustData.ts": async () => trustData,
    "/convex/trustSetup.ts": async () => trustSetup,
  });
  const account = "fixture-maintainer";
  const organization = "fixture-org";
  const token = "npm-test-session-token";
  const approved = "npm-one-time-fixture";
  const targets = ["first", "second"].map((packageName, i) => ({
    packageName, repositoryId: String(i + 10), repository: { owner: "fixture", name: packageName }, environment: "latest",
  }));
  const bootstrap = { packageName: "first-release", repositoryId: "30", repository: { owner: "fixture", name: "first-release" }, environment: "latest" };
  const existing = { ...bootstrap, packageName: "already-published", repositoryId: "31" };
  const connection = await t.run(async ({ db }) => {
    const id = await db.insert("connections", {
      organization, account: { id: account, name: account }, system: "npm", reach: ["*"], sealed: "unused",
      keyVersion: 1, expiresAt: null, refreshable: false, refreshLockedUntil: 0, connectedAt: Date.now(),
    });
    for (const target of [...targets, bootstrap, existing]) await db.insert("grants", {
      connection: id, holder: `repository:${target.repositoryId}`, resourceType: "package",
      permission: "publish", instance: target.packageName, names: "resource",
    });
    await db.insert("grants", { connection: id, holder: "repository:20", resourceType: "package", permission: "publish", instance: "*", names: "every" });
    return id;
  });
  const ungranted = { ...targets[0]!, packageName: "wildcard", repositoryId: "20" };
  const configured = new Map<string, any>();
  const writes: string[] = [];
  let published = false;
  let reusable = false;
  let ended = false;
  const prevKey = process.env.CONNECTION_KEY;
  const prevRegistry = process.env.NPM_REGISTRY_URL;
  const prevNow = Date.now;
  let elapsed = 0;
  Date.now = () => prevNow() + elapsed;
  process.env.CONNECTION_KEY = `1:${Buffer.alloc(32, 1).toString("base64")}`;
  const server = Bun.serve({ hostname: "127.0.0.1", port: 0, async fetch(request) {
    const url = new URL(request.url);
    if (url.pathname === "/-/v1/login") return Response.json({ loginUrl: "https://www.npmjs.com/login", doneUrl: url.origin + "/-/login-poll" });
    if (url.pathname === "/-/login-poll") return Response.json({ token });
    if (url.pathname === "/-/trust-poll") return Response.json({ token: approved });
    if (request.method === "GET" && (url.pathname === "/first-release" || url.pathname === "/already-published")) {
      return published || url.pathname === "/already-published"
        ? Response.json({ maintainers: [{ name: account }] }) : new Response(null, { status: 404 });
    }
    expect(request.headers.get("authorization")).toBe(`Bearer ${token}`);
    if (url.pathname === "/-/whoami") return Response.json({ username: account });
    if (request.method === "DELETE" && url.pathname.startsWith("/-/user/token/")) {
      ended = true;
      return new Response(null, { status: 204 });
    }
    if (url.pathname === "/first-release" || url.pathname === "/already-published") {
      expect(url.pathname).toBe("/first-release");
      expect(request.method).toBe("PUT");
      if (request.headers.get("npm-otp") !== approved) {
        return Response.json({ authUrl: "https://www.npmjs.com/auth/cli/approve", doneUrl: url.origin + "/-/trust-poll" }, { status: 401 });
      }
      expect(await request.json()).toMatchObject({ name: bootstrap.packageName, "dist-tags": { latest: "0.0.0" } });
      writes.push("placeholder");
      published = true;
      return Response.json({});
    }
    const [, name] = url.pathname.match(/^\/-\/package\/([^/]+)\/trust$/) ?? [];
    if (name === undefined) throw new Error("Unexpected request");
    if (request.method === "GET") return Response.json(configured.has(name) ? [configured.get(name)] : []);
    if (!reusable && request.headers.get("npm-otp") !== approved) {
      return Response.json({ authUrl: "https://www.npmjs.com/auth/cli/approve", doneUrl: url.origin + "/-/trust-poll" }, { status: 401 });
    }
    reusable = true;
    const [publisher] = await request.json();
    writes.push(name);
    configured.set(name, { id: name, ...publisher });
    return Response.json([]);
  } });
  process.env.NPM_REGISTRY_URL = server.url.origin;

  const identity = { connection, organization, owner: "jive-owner" };
  try {
    expect(await t.query(list, { organization, connection, targets: [...targets, ungranted] }))
      .toMatchObject([{ packageName: "first", verified: false }, { packageName: "second", verified: false }]);
    expect(await t.mutation(enroll, { organization, connection, targets: [targets[0], ungranted] })).toBe(1);
    expect(await t.mutation(enroll, { organization, connection, targets: [targets[0], ungranted] })).toBe(0);
    expect(await t.run(({ db }) => db.query("grants").withIndex("by_connection_and_holder", (q) =>
      q.eq("connection", connection).eq("holder", "repository:20")).collect()))
      .toMatchObject([{ instance: "*" }, { instance: "wildcard" }]);
    const start = await t.action(runStart, { ...identity, targets });
    expect(start).toMatchObject({ status: "waiting", count: 2, account });
    if (start.status !== "waiting") throw new Error("Missing approval request");
    expect(start).not.toHaveProperty("token");
    const request = { ...identity, requestId: start.requestId, permitted: targets };
    expect(await t.action(runPoll, { ...request, owner: "other" })).toMatchObject({ status: "refused" });
    expect(await t.action(runStart, { ...identity, firstRelease: true, targets })).toMatchObject({ status: "refused" });
    const first = await t.action(runStart, { ...identity, firstRelease: true, targets: [bootstrap] });
    expect(first).toMatchObject({ status: "waiting", count: 1, account });
    if (first.status !== "waiting") throw new Error("Missing first release approval");
    const firstRequest = { ...identity, requestId: first.requestId, permitted: [bootstrap] };
    expect(await t.action(runPoll, firstRequest)).toMatchObject({ status: "refused" });
    expect(await t.action(runPoll, { ...request, firstRelease: true })).toMatchObject({ status: "refused" });
    let challengeCount = 0;
    let terminal: TrustSetupReply = start;
    for (let step = 0; step < 12; step++) {
      elapsed += 6_000;
      terminal = await t.action(runPoll, request);
      if (terminal.status === "waiting" && terminal.url.includes("/auth/")) challengeCount++;
      if (terminal.status === "done" || terminal.status === "refused") break;
    }
    expect(terminal).toEqual({ status: "done" });
    expect(challengeCount).toBe(1);
    expect(ended).toBe(true);
    expect(writes).toEqual(["first", "second"]);
    expect(configured.get("first")).toMatchObject({ claims: { repository: "fixture/first", workflow_ref: { file: "pipeline.yml" }, environment: "latest" }, permissions: ["createPackage"] });
    expect(await t.query(list, { organization, connection, targets })).toMatchObject([{ verified: true }, { verified: true }]);
    terminal = first;
    let placeholderChallenge = false;
    for (let step = 0; step < 12; step++) {
      elapsed += 6_000;
      terminal = await t.action(runPoll, { ...firstRequest, firstRelease: true });
      if (terminal.status === "waiting" && terminal.url.includes("/auth/")) placeholderChallenge = !published;
      if (terminal.status === "done" || terminal.status === "refused") break;
    }
    expect(terminal).toEqual({ status: "done" });
    expect(placeholderChallenge).toBe(true);
    expect(writes).toEqual(["first", "second", "placeholder", bootstrap.packageName]);
    expect(configured.get(bootstrap.packageName)).toMatchObject({ claims: { repository: "fixture/first-release", workflow_ref: { file: "pipeline.yml" }, environment: "latest" }, permissions: ["createPackage"] });
    expect(await t.query(list, { organization, connection, targets: [bootstrap] })).toMatchObject([{ verified: true }]);
    const alreadyPublished = await t.action(runStart, { ...identity, firstRelease: true, targets: [existing] });
    if (alreadyPublished.status !== "waiting") throw new Error("Missing approval");
    elapsed += 6_000;
    const existingRequest = { ...identity, requestId: alreadyPublished.requestId, permitted: [existing], firstRelease: true };
    expect(await t.action(runPoll, existingRequest)).toMatchObject({ status: "working" });
    elapsed += 6_000;
    expect(await t.action(runPoll, existingRequest)).toMatchObject({ status: "refused", reason: expect.stringContaining("already exists") });
    expect(writes).toEqual(["first", "second", "placeholder", bootstrap.packageName]);
    expect(await t.run(({ db }) => db.query("trustRequests").collect())).toEqual([]);
  } finally {
    Date.now = prevNow;
    server.stop(true);
    if (prevKey === undefined) delete process.env.CONNECTION_KEY;
    else process.env.CONNECTION_KEY = prevKey;
    if (prevRegistry === undefined) delete process.env.NPM_REGISTRY_URL;
    else process.env.NPM_REGISTRY_URL = prevRegistry;
  }
});

test("a connection whose sign-in checked only organizations can't start package trust or seed publish grants", async () => {
  const t = convexTest(schema, {
    "/convex/_generated/api.js": async () => ({}),
    "/convex/trustData.ts": async () => trustData,
  });
  const organization = "fixture-org";
  const connection = await t.run(({ db }) => db.insert("connections", {
    organization, system: "npm", account: { id: "owner", name: "owner" }, reach: ["*"], sealed: "unused",
    keyVersion: 1, expiresAt: null, refreshable: false, refreshLockedUntil: 0, connectedAt: Date.now(),
    resources: [{ provider: "package-registry", resourceType: "organization" }],
  }));
  const args = { organization, connection, targets: [{
    packageName: "fixture", repositoryId: "10", repository: { owner: "fixture", name: "fixture" }, environment: "latest",
  }] };
  expect(await t.query(makeFunctionReference<"query">("trustData:connectedAccount"), { organization, connection })).toBeNull();
  expect(await t.query(list, args)).toEqual([]);
  await expect(t.mutation(enroll, args)).rejects.toThrow("The audited npm package grants are unavailable.");
});
