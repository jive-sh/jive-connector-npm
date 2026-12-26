import { expect, test } from "bun:test";
import { Option } from "effect";
import { beginWebLogin, endWebSession, pollWebLogin } from "../src/component/npm/webLogin";

test("npm's browser login keeps polling information away from the approval link and never follows a redirect", async () => {
  const token = "npm_fixture_ephemeral_session";
  let foreign = false;
  let redirect = false;
  let redirected = false;
  let polls = 0;
  let ended = false;
  const server = Bun.serve({ hostname: "127.0.0.1", port: 0, fetch(request) {
    const url = new URL(request.url);
    if (request.method === "POST" && url.pathname === "/-/v1/login") {
      expect(request.headers.get("npm-auth-type")).toBe("web");
      return Response.json({ loginUrl: "https://www.npmjs.com/login?next=fixture", doneUrl: foreign ? "https://wrong.example/-/done" : `${url.origin}/-/done` });
    }
    if (request.method === "GET" && url.pathname === "/-/done") {
      if (redirect) return Response.redirect(new URL("/-/redirected", url), 302);
      polls++;
      return polls === 1 ? new Response(null, { status: 202, headers: { "retry-after": "7" } }) : Response.json({ token });
    }
    if (url.pathname === "/-/redirected") redirected = true;
    if (request.method === "DELETE" && url.pathname === `/-/user/token/${token}`) {
      ended = request.headers.get("authorization") === `Bearer ${token}`;
      return new Response(null, { status: 204 });
    }
    return new Response(null, { status: 404 });
  } });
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
    server.stop(true);
  }
});

test("a registry outage or rate limit while npm's sign-in is open keeps the login waiting", async () => {
  const answers = [
    new Response("busy", { status: 503 }),
    new Response(null, { status: 429, headers: { "retry-after": "10" } }),
    Response.json({ token: "npm_fixture_ephemeral_session" }),
  ];
  const server = Bun.serve({ hostname: "127.0.0.1", port: 0, fetch: () => answers.shift() ?? new Response(null, { status: 404 }) });
  const deviceCode = JSON.stringify({ poll: `${server.url.origin}/-/v1/done?sessionId=fixture`, startedAt: Date.now() });
  try {
    expect(await pollWebLogin(deviceCode, server.url.origin)).toEqual({ status: "pending", extraMs: 0 });
    expect(await pollWebLogin(deviceCode, server.url.origin)).toEqual({ status: "pending", extraMs: 5000 });
    expect(await pollWebLogin(deviceCode, server.url.origin)).toMatchObject({ status: "connected" });
    expect(await pollWebLogin(deviceCode, server.url.origin)).toEqual({ status: "expired" });
  } finally {
    server.stop(true);
  }
  // Unreachable: the server is gone.
  expect(await pollWebLogin(deviceCode, server.url.origin)).toEqual({ status: "pending", extraMs: 0 });
});
