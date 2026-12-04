import { expect, test } from "bun:test";
import { convexTest } from "convex-test";
import { makeFunctionReference } from "convex/server";
import schema from "../src/component/schema";
import * as trustData from "../src/component/trustData";
import * as trustSetup from "../src/component/trustSetup";
import type { TrustSetupReply } from "../src/component/trustState";

const runStart = makeFunctionReference<"action", any, TrustSetupReply>("trustSetup:start");
const runPoll = makeFunctionReference<"action", any, TrustSetupReply>("trustSetup:poll");
const list = makeFunctionReference<"query", any, { packageName: string; verified: boolean }[]>("trustData:targets");
const enroll = makeFunctionReference<"mutation", any, number>("trustData:ensureAuditedGrants");

test("one npm web approval sets up and verifies the exact granted batch", async () => {
  const t = convexTest(schema, {
    "/convex/_generated/api.js": async () => ({}),
    "/convex/trustData.ts": async () => trustData,
    "/convex/trustSetup.ts": async () => trustSetup,
  });
  const registry = "https://registry.npmjs.org";
  const account = "fixture-maintainer";
  const organization = "fixture-org";
  const token = "npm-test-session-token";
  const approved = "npm-one-time-fixture";
  const targets = ["first", "second"].map((packageName, i) => ({
    packageName, repositoryId: String(i + 10), repository: { owner: "fixture", name: packageName }, environment: "latest",
  }));
  const connection = await t.run(async ({ db }) => {
    const id = await db.insert("connections", {
      organization, account: { id: account, name: account }, system: "npm", reach: ["*"], sealed: "unused",
      keyVersion: 1, expiresAt: null, refreshable: false, refreshLockedUntil: 0, connectedAt: Date.now(),
    });
    for (const target of targets) await db.insert("grants", {
      connection: id, holder: `repository:${target.repositoryId}`, resourceType: "package",
      permission: "publish", instance: target.packageName, names: "resource",
    });
    await db.insert("grants", { connection: id, holder: "repository:20", resourceType: "package", permission: "publish", instance: "*", names: "every" });
    return id;
  });
  const ungranted = { ...targets[0]!, packageName: "wildcard", repositoryId: "20" };
  const configured = new Map<string, any>();
  const writes: string[] = [];
  let reusable = false;
  let ended = false;
  const prevFetch = globalThis.fetch;
  const prevKey = process.env.CONNECTION_KEY;
  const prevRegistry = process.env.NPM_REGISTRY_URL;
  const prevNow = Date.now;
  let elapsed = 0;
  Date.now = () => prevNow() + elapsed;
  process.env.CONNECTION_KEY = `1:${Buffer.alloc(32, 1).toString("base64")}`;
  process.env.NPM_REGISTRY_URL = registry;
  globalThis.fetch = Object.assign(async (input: string | URL | Request, init?: RequestInit) => {
    const request = new Request(input, init);
    const url = new URL(request.url);
    expect(url.origin).toBe(registry);
    if (url.pathname === "/-/v1/login") return Response.json({ loginUrl: "https://www.npmjs.com/login", doneUrl: registry + "/-/login-poll" });
    if (url.pathname === "/-/login-poll") return Response.json({ token });
    if (url.pathname === "/-/trust-poll") return Response.json({ token: approved });
    expect(request.headers.get("authorization")).toBe(`Bearer ${token}`);
    if (url.pathname === "/-/whoami") return Response.json({ username: account });
    if (request.method === "DELETE" && url.pathname.startsWith("/-/user/token/")) {
      ended = true;
      return new Response(null, { status: 204 });
    }
    const [, name] = url.pathname.match(/^\/-\/package\/([^/]+)\/trust$/) ?? [];
    if (name === undefined) throw new Error("Unexpected request");
    if (request.method === "GET") return Response.json(configured.has(name) ? [configured.get(name)] : []);
    if (!reusable && request.headers.get("npm-otp") !== approved) {
      return Response.json({ authUrl: "https://www.npmjs.com/auth/cli/approve", doneUrl: registry + "/-/trust-poll" }, { status: 401 });
    }
    reusable = true;
    const [publisher] = await request.json();
    writes.push(name);
    configured.set(name, { id: name, ...publisher });
    return Response.json([]);
  }, { preconnect: prevFetch.preconnect });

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
    expect(await t.run(({ db }) => db.query("trustRequests").collect())).toEqual([]);
  } finally {
    Date.now = prevNow;
    globalThis.fetch = prevFetch;
    if (prevKey === undefined) delete process.env.CONNECTION_KEY;
    else process.env.CONNECTION_KEY = prevKey;
    if (prevRegistry === undefined) delete process.env.NPM_REGISTRY_URL;
    else process.env.NPM_REGISTRY_URL = prevRegistry;
  }
});
