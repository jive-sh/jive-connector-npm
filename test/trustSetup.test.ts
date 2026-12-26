import { expect, test } from "bun:test";
import { verify as verifySignature } from "node:crypto";
import { convexTest } from "convex-test";
import { actionGeneric, createFunctionHandle, makeFunctionReference } from "convex/server";
import { v } from "convex/values";
import * as connectionModule from "../src/component/connection";
import * as passkeyReference from "../src/component/passkeyReference";
import * as resource from "../src/component/resource";
import schema from "../src/component/schema";
import * as trustData from "../src/component/trustData";
import * as trustSetup from "../src/component/trustSetup";
import type { TrustSetupReply } from "../src/component/trustState";
import { fromBase64Url, NPM_RP_ID, toBase64Url } from "../src/npmSecurityKey";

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

test("setting up again while an earlier npm sign-in is still recorded gives a new link that survives its sign-in", async () => {
  const t = convexTest(schema, {
    "/convex/_generated/api.js": async () => ({}),
    "/convex/passkeyReference.ts": async () => passkeyReference,
    "/convex/resource.ts": async () => resource,
    "/convex/trustData.ts": async () => trustData,
    "/convex/trustSetup.ts": async () => trustSetup,
  });
  const account = "fixture-maintainer";
  const organization = "fixture-org";
  const target = { packageName: "fixture", repositoryId: "10", repository: { owner: "fixture", name: "fixture" }, environment: "latest" };
  const connection = await t.run(async ({ db }) => {
    const id = await db.insert("connections", {
      organization, account: { id: account, name: account }, system: "npm", reach: ["*"], sealed: "unused",
      keyVersion: 1, expiresAt: null, refreshable: false, refreshLockedUntil: 0, connectedAt: Date.now(),
    });
    await db.insert("grants", { connection: id, holder: `repository:${target.repositoryId}`, resourceType: "package", permission: "publish", instance: target.packageName, names: "resource" });
    return id;
  });
  const prevKey = process.env.CONNECTION_KEY;
  const prevRegistry = process.env.NPM_REGISTRY_URL;
  const prevNow = Date.now;
  let elapsed = 0;
  Date.now = () => prevNow() + elapsed;
  process.env.CONNECTION_KEY = `1:${Buffer.alloc(32, 1).toString("base64")}`;
  // npm's browser login as registry.npmjs.org answers it: each login is a session; its done URL answers 202 with
  // retry-after until someone signs in, then 200 with the token once, then 404 (as for any unknown session). npm forgets
  // a login nobody signed in to after 5 minutes (measured 2026-12-22: 202 until 300 s, then 404).
  const sessions = new Map<string, { startedAt: number; signedIn: boolean; collected: boolean }>();
  const server = Bun.serve({ hostname: "127.0.0.1", port: 0, fetch(request) {
    const url = new URL(request.url);
    if (request.method === "POST" && url.pathname === "/-/v1/login") {
      const id = crypto.randomUUID();
      sessions.set(id, { startedAt: Date.now(), signedIn: false, collected: false });
      return Response.json({ loginUrl: `https://www.npmjs.com/login?next=/login/cli/${id}`, doneUrl: `${url.origin}/-/v1/done?sessionId=${id}` });
    }
    if (request.method === "GET" && url.pathname === "/-/v1/done") {
      const session = sessions.get(url.searchParams.get("sessionId") ?? "");
      if (session === undefined || session.collected || (!session.signedIn && Date.now() - session.startedAt >= 5 * 60_000)) return Response.json({ message: "not found" }, { status: 404 });
      if (!session.signedIn) return new Response(null, { status: 202, headers: { "retry-after": "3" } });
      session.collected = true;
      return Response.json({ token: "npm_fixture_session_token" });
    }
    if (url.pathname === "/-/whoami") return Response.json({ username: account });
    if (url.pathname === `/-/package/${target.packageName}/trust`) return Response.json([]);
    return new Response(null, { status: 404 });
  } });
  process.env.NPM_REGISTRY_URL = server.url.origin;
  const identity = { connection, organization, owner: "jive-owner" };
  const signInAt = (link: string) => {
    const session = sessions.get(link.slice(link.lastIndexOf("/") + 1));
    if (session === undefined) throw new Error("The link is no npm login");
    session.signedIn = true;
  };
  try {
    const first = await t.action(runStart, { ...identity, targets: [target] });
    if (first.status !== "waiting") throw new Error("Missing approval request");
    // The page that showed the first link was reloaded, so nothing polled it. Six minutes later the owner taps Set up
    // again.
    elapsed += 6 * 60_000;
    const again = await t.action(runStart, { ...identity, targets: [target] });
    if (again.status !== "waiting" && again.status !== "working") throw new Error(`Expected an approval, got ${JSON.stringify(again)}`);
    const request = { ...identity, requestId: again.requestId, permitted: [target] };
    // The panel shows the link of the latest waiting reply, as the app does.
    let shown = again;
    while (shown.status !== "waiting") {
      elapsed += 6_000;
      const reply = await t.action(runPoll, request);
      if (reply.status !== "waiting" && reply.status !== "working") throw new Error(`Expected the npm link, got ${JSON.stringify(reply)}`);
      shown = reply;
    }
    expect(shown.url).not.toBe(first.url);
    signInAt(shown.url);
    elapsed += 30_000;
    expect(await t.action(runPoll, request)).toMatchObject({ status: "working" });
    // Once signed in, tapping again resumes the same request and starts no new npm login.
    const logins = sessions.size;
    expect(await t.action(runStart, { ...identity, targets: [target] })).toMatchObject({ requestId: again.requestId });
    expect(sessions.size).toBe(logins);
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

test("trustSetup automatically approves npm 2FA via the internal org signer handle and records connection verification", async () => {
  const keyPair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  const publicKeySpki = Buffer.from(await crypto.subtle.exportKey("spki", keyPair.publicKey)).toString("base64");
  const spkiPem = `-----BEGIN PUBLIC KEY-----\n${publicKeySpki}\n-----END PUBLIC KEY-----\n`;
  const credentialId = "org-trust-passkey-1";
  const challenge = toBase64Url(new Uint8Array(16).fill(11));
  let signCalls = 0;

  const keysModule = {
    signPasskeyInternal: actionGeneric({
      args: { key: v.string(), rpId: v.string(), credentialId: v.optional(v.string()), signedBytes: v.bytes() },
      returns: v.object({ credentialId: v.string(), publicKeySpki: v.string(), signature: v.bytes() }),
      handler: async (_ctx, args) => {
        signCalls++;
        expect(args.rpId).toBe(NPM_RP_ID);
        const signature = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, keyPair.privateKey, args.signedBytes);
        return { credentialId, publicKeySpki, signature };
      },
    }),
    makeHandle: actionGeneric({
      args: {},
      handler: async () => await createFunctionHandle(makeFunctionReference<"action">("keys:signPasskeyInternal")),
    }),
  };

  const t = convexTest(schema, {
    "/convex/_generated/api.js": async () => ({}),
    "/convex/passkeyReference.ts": async () => passkeyReference,
    "/convex/resource.ts": async () => resource,
    "/convex/trustData.ts": async () => trustData,
    "/convex/trustSetup.ts": async () => trustSetup,
    "/convex/connection.ts": async () => connectionModule,
    "/convex/keys.ts": async () => keysModule,
  });

  const account = "fixture-maintainer";
  const organization = "fixture-org";
  const token = "npm-test-session-token";
  const target = { packageName: "auto-trusted", repositoryId: "40", repository: { owner: "fixture", name: "auto-trusted" }, environment: "latest" };
  const connection = await t.run(async ({ db }) => {
    const id = await db.insert("connections", {
      organization, account: { id: account, name: account }, system: "npm", reach: ["*"], sealed: "unused",
      keyVersion: 1, expiresAt: null, refreshable: false, refreshLockedUntil: 0, connectedAt: Date.now(),
    });
    await db.insert("grants", {
      connection: id, holder: `repository:${target.repositoryId}`, resourceType: "package",
      permission: "publish", instance: target.packageName, names: "resource",
    });
    return id;
  });

  const approvedAuth = new Set<string>();
  let authCounter = 0;
  let published = false;
  const configured = new Map<string, any>();

  const prevKey = process.env.CONNECTION_KEY;
  const prevRegistry = process.env.NPM_REGISTRY_URL;
  const prevNow = Date.now;
  let elapsed = 0;
  Date.now = () => prevNow() + elapsed;
  process.env.CONNECTION_KEY = `1:${Buffer.alloc(32, 2).toString("base64")}`;

  const server = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    async fetch(request) {
      const url = new URL(request.url);
      if (url.pathname === "/-/v1/login") return Response.json({ loginUrl: "https://www.npmjs.com/login", doneUrl: `${url.origin}/-/login-poll` });
      if (url.pathname === "/-/login-poll") return Response.json({ token });
      if (url.pathname.startsWith("/auth/cli/") && request.method === "GET") {
        const authId = url.pathname.slice("/auth/cli/".length);
        const html = `<!doctype html><script>window.__context__ = ${JSON.stringify({
          headerName: "x-spiferack",
          hash: "manifest-trust",
          context: {
            publicKeyCredentialRequestOptions: {
              challenge,
              rpId: NPM_RP_ID,
              allowCredentials: [{ type: "public-key", id: credentialId }],
            },
            csrftoken: "csrf-trust",
            action: `/login/security-key/${authId}`,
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
        if (body.webAuthnAssertion?.id !== credentialId || !authData || !clientData || !signature) return new Response("bad", { status: 400 });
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
      if (url.pathname === "/-/whoami") return Response.json({ username: account });
      if (request.method === "DELETE" && url.pathname.startsWith("/-/user/token/")) return new Response(null, { status: 204 });
      if (url.pathname === "/auto-trusted" && request.method === "GET") {
        return published ? Response.json({ maintainers: [{ name: account }] }) : new Response(null, { status: 404 });
      }
      const otp = request.headers.get("npm-otp");
      if (url.pathname === "/auto-trusted" && request.method === "PUT") {
        if (!otp || !approvedAuth.has(otp.replace(/^otp-/, ""))) {
          const authId = `trust-auth-${++authCounter}`;
          return Response.json({ authUrl: `${url.origin}/auth/cli/${authId}`, doneUrl: `${url.origin}/-/v1/done?authId=${authId}` }, { status: 401 });
        }
        published = true;
        return Response.json({});
      }
      if (url.pathname === "/-/package/auto-trusted/trust") {
        if (request.method === "GET") return Response.json(configured.has("auto-trusted") ? [configured.get("auto-trusted")] : []);
        if (!otp || !approvedAuth.has(otp.replace(/^otp-/, ""))) {
          const authId = `trust-auth-${++authCounter}`;
          return Response.json({ authUrl: `${url.origin}/auth/cli/${authId}`, doneUrl: `${url.origin}/-/v1/done?authId=${authId}` }, { status: 401 });
        }
        const [publisher] = await request.json();
        configured.set("auto-trusted", { id: "auto-trusted", ...publisher });
        return Response.json([]);
      }
      return new Response(null, { status: 404 });
    },
  });
  process.env.NPM_REGISTRY_URL = server.url.origin;

  try {
    const handle = await t.action(makeFunctionReference<"action">("keys:makeHandle"), {});
    await t.mutation(makeFunctionReference<"mutation">("connection:configurePasskeySigner"), { organization, signer: handle, key: "npm-connector-key" });
    const identity = { connection, organization, owner: "jive-owner", firstRelease: true as const };
    const started = await t.action(runStart, { ...identity, targets: [target] });
    if (started.status !== "waiting") throw new Error("Expected login wait");

    let challengeWaits = 0;
    let reply: TrustSetupReply = started;
    for (let step = 0; step < 12; step++) {
      elapsed += 6_000;
      reply = await t.action(runPoll, {
        ...identity,
        requestId: started.requestId,
        permitted: [target],
      });
      if (reply.status === "waiting" && reply.url.includes("/auth/")) challengeWaits++;
      if (reply.status === "done" || reply.status === "refused") break;
    }
    expect(reply).toEqual({ status: "done" });
    expect(challengeWaits).toBe(0);
    expect(signCalls).toBe(2);
    expect(published).toBe(true);
    expect(configured.has("auto-trusted")).toBe(true);

    // npm approving a page the passkey answered proves this account's setup step.
    const [listed] = await t.query(makeFunctionReference<"query">("connection:forOrganization"), { organization });
    expect(listed).toMatchObject({ connection, status: { _tag: "Connected" }, setup: [{ step: "passkey", completedAt: expect.any(Number) }] });
  } finally {
    Date.now = prevNow;
    server.stop(true);
    if (prevKey === undefined) delete process.env.CONNECTION_KEY;
    else process.env.CONNECTION_KEY = prevKey;
    if (prevRegistry === undefined) delete process.env.NPM_REGISTRY_URL;
    else process.env.NPM_REGISTRY_URL = prevRegistry;
  }
});
