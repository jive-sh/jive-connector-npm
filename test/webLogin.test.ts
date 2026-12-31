import { expect, test } from "bun:test";
import { Option } from "effect";
import { beginWebLogin, endWebSession, pollWebApproval, pollWebLogin, webApprovalOf } from "../src/component/npm/webLogin";
import { empty, headerOf } from "./json";

test("npm's browser login keeps polling information away from the approval link and never follows a redirect", async () => {
  const token = "npm_fixture_ephemeral_session";
  let foreign = false;
  let redirect = false;
  let redirected = false;
  let polls = 0;
  let ended = false;
  const server = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    fetch(request) {
      const url = new URL(request.url);
      if (request.method === "POST" && url.pathname === "/-/v1/login") {
        expect(headerOf(request, "npm-auth-type")).toEqual(Option.some("web"));
        return Response.json({
          loginUrl: "https://www.npmjs.com/login?next=fixture",
          doneUrl: foreign ? "https://wrong.example/-/done" : `${url.origin}/-/done`,
        });
      }
      if (request.method === "GET" && url.pathname === "/-/done") {
        if (redirect) return Response.redirect(new URL("/-/redirected", url), 302);
        polls++;
        return polls === 1 ? empty(202, { "retry-after": "7" }) : Response.json({ token });
      }
      if (url.pathname === "/-/redirected") redirected = true;
      if (request.method === "DELETE" && url.pathname === `/-/user/token/${token}`) {
        ended = Option.contains(headerOf(request, "authorization"), `Bearer ${token}`);
        return empty(204);
      }
      return empty(404);
    },
  });
  const registryUrl = server.url.origin;
  try {
    foreign = true;
    expect(await beginWebLogin(registryUrl)).toEqual(Option.none());
    foreign = false;
    const granted = Option.getOrThrow(await beginWebLogin(registryUrl));
    expect(granted).toMatchObject({ userCode: "", maybeVerificationUrlComplete: Option.some("https://www.npmjs.com/login?next=fixture") });
    expect(Option.getOrThrow(granted.maybeVerificationUrlComplete)).not.toContain("/-/done");
    expect(await pollWebLogin(JSON.stringify({ poll: "https://wrong.example/-/done", startedAt: Date.now() }), registryUrl)).toEqual({ status: "expired" });
    redirect = true;
    expect(await pollWebLogin(granted.deviceCode, registryUrl)).toEqual({ status: "expired" });
    expect(redirected).toBe(false);
    redirect = false;
    expect(await pollWebLogin(granted.deviceCode, registryUrl)).toEqual({ status: "pending", extraMs: 2000 });
    const approved = await pollWebLogin(granted.deviceCode, registryUrl);
    expect(approved).toMatchObject({ status: "connected", token });
    expect(await endWebSession(token, registryUrl)).toBe(true);
    expect(ended).toBe(true);
  } finally {
    await server.stop(true);
  }
});

test("npm's answer that holds no token expires the sign-in, and one that can't be read says so without quoting it", async () => {
  const token = "npm_fixture_ephemeral_session";
  let answer = "";
  const server = Bun.serve({ hostname: "127.0.0.1", port: 0, fetch: () => new Response(answer) });
  const deviceCode = JSON.stringify({ poll: `${server.url.origin}/-/v1/done`, startedAt: Date.now() });
  try {
    for (const given of ["{}", '{"token":null}', '{"token":7}', '{"token":"short"}', `{"token":"${token} x"}`]) {
      answer = given;
      expect(await pollWebLogin(deviceCode, server.url.origin)).toEqual({ status: "expired" });
    }
    for (const given of ["null", `${token} is no JSON`]) {
      answer = given;
      await expect(pollWebLogin(deviceCode, server.url.origin)).rejects.toThrow("npm's answer can't be read");
    }
    for (const code of ["{}", '{"poll":null,"startedAt":1}', JSON.stringify({ poll: `${server.url.origin}/-/v1/done`, startedAt: Date.now() - 11 * 60_000 })]) {
      expect(await pollWebLogin(code, server.url.origin)).toEqual({ status: "expired" });
    }
  } finally {
    await server.stop(true);
  }
});

test("an approval page is npm's own, or this machine's for a registry on it, and its result is the registry's", () => {
  const page = "https://www.npmjs.com/auth/cli/1";
  const registry = "https://registry.npmjs.org";
  const done = `${registry}/-/v1/done?authId=1`;
  const local = "http://127.0.0.1:4873";
  expect(webApprovalOf(page, done, registry)).toEqual(Option.some({ page, poll: done }));
  expect(webApprovalOf(`${local}/auth`, `${local}/-/done`, local)).toEqual(Option.some({ page: `${local}/auth`, poll: `${local}/-/done` }));
  for (const [pageUrl, resultUrl] of [
    ["https://evil.example/auth/cli/1", done],
    [`${local}/auth`, done],
    ["https://user@www.npmjs.com/auth", done],
    [`${page}#x`, done],
    ["nowhere", done],
    [page, "https://evil.example/-/v1/done"],
    [page, `${registry}/other`],
    [page, "nowhere"],
    [`${page}?${"x".repeat(4096)}`, done],
  ] as const)
    expect(webApprovalOf(pageUrl, resultUrl, registry)).toEqual(Option.none());
  for (const wrong of ["http://registry.npmjs.org", "https://user:pass@registry.npmjs.org"])
    expect(() => webApprovalOf(page, done, wrong)).toThrow("The npm registry URL is unavailable.");
});

test("a registry outage or rate limit while npm's sign-in is open keeps the login waiting", async () => {
  const answers = [new Response("busy", { status: 503 }), empty(429, { "retry-after": "10" }), Response.json({ token: "npm_fixture_ephemeral_session" })];
  const server = Bun.serve({ hostname: "127.0.0.1", port: 0, fetch: () => Option.getOrElse(Option.fromUndefinedOr(answers.shift()), () => empty(404)) });
  const deviceCode = JSON.stringify({ poll: `${server.url.origin}/-/v1/done?sessionId=fixture`, startedAt: Date.now() });
  try {
    expect(await pollWebLogin(deviceCode, server.url.origin)).toEqual({ status: "pending", extraMs: 0 });
    expect(await pollWebLogin(deviceCode, server.url.origin)).toEqual({ status: "pending", extraMs: 5000 });
    expect(await pollWebLogin(deviceCode, server.url.origin)).toMatchObject({ status: "connected" });
    expect(await pollWebLogin(deviceCode, server.url.origin)).toEqual({ status: "expired" });
  } finally {
    await server.stop(true);
  }
  // Unreachable: the server is gone.
  expect(await pollWebLogin(deviceCode, server.url.origin)).toEqual({ status: "pending", extraMs: 0 });
});

test("a cross-IP 403 forbidden while npm's sign-in is open keeps the login waiting until 200, while 404, 410, and expiry still end it", async () => {
  const token = "npm_fixture_ephemeral_session";
  const answers = [Response.json({ message: "forbidden" }, { status: 403 }), Response.json({ token }), empty(404), empty(410)];
  const server = Bun.serve({ hostname: "127.0.0.1", port: 0, fetch: () => Option.getOrElse(Option.fromUndefinedOr(answers.shift()), () => empty(404)) });
  const deviceCode = JSON.stringify({ poll: `${server.url.origin}/-/v1/done?sessionId=fixture`, startedAt: Date.now() });
  const expiredCode = JSON.stringify({ poll: `${server.url.origin}/-/v1/done?sessionId=fixture`, startedAt: Date.now() - 11 * 60_000 });
  try {
    expect(await pollWebLogin(deviceCode, server.url.origin)).toEqual({ status: "pending", extraMs: 0 });
    expect(await pollWebLogin(deviceCode, server.url.origin)).toMatchObject({ status: "connected", token });
    expect(await pollWebLogin(deviceCode, server.url.origin)).toEqual({ status: "expired" });
    expect(await pollWebLogin(deviceCode, server.url.origin)).toEqual({ status: "expired" });
    expect(await pollWebLogin(expiredCode, server.url.origin)).toEqual({ status: "expired" });
  } finally {
    await server.stop(true);
  }
});

test("pollWebApproval treats 403, 429, and 5xx as pending, returns the OTP on 200, and expires on 404", async () => {
  const otp = "npm-one-time-result-403";
  const answers = [
    Response.json({ message: "forbidden" }, { status: 403 }),
    empty(429),
    new Response("error", { status: 500 }),
    Response.json({ token: otp }),
    empty(404),
  ];
  const server = Bun.serve({ hostname: "127.0.0.1", port: 0, fetch: () => Option.getOrElse(Option.fromUndefinedOr(answers.shift()), () => empty(404)) });
  const pollUrl = `${server.url.origin}/-/v1/done?authId=fixture`;
  try {
    expect(await pollWebApproval(pollUrl, server.url.origin)).toEqual({ status: "pending" });
    expect(await pollWebApproval(pollUrl, server.url.origin)).toEqual({ status: "pending" });
    expect(await pollWebApproval(pollUrl, server.url.origin)).toEqual({ status: "pending" });
    expect(await pollWebApproval(pollUrl, server.url.origin)).toEqual({ status: "approved", otp });
    expect(await pollWebApproval(pollUrl, server.url.origin)).toEqual({ status: "expired" });
  } finally {
    await server.stop(true);
  }
});
