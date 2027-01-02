import { afterEach, beforeEach, expect, test } from "bun:test";
import { Effect, Option, Result, Schema, pipe } from "effect";
import { npmRegistryLayer } from "../src/component/npm/impl";
import { NpmRegistry, type INpmRegistry, type RegistryRequestFailed } from "../src/component/npm/interface";
import { bearerOf, bodyOf, headerOf, json } from "./json";

const packageName = "@acme/site";
const message = "Use @acme/replacement";
const account = { token: "registry-test-token" };
const otp = "test-approval";
const acting = { packageName, account, maybeOtp: Option.none<string>() };
const stable = { name: packageName, version: "1.0.0", deprecated: "Use v2", dist: { integrity: "sha512-old" } };
const preview = { name: packageName, version: "2.0.0-beta.1", dist: { integrity: "sha512-new" }, dependencies: { other: "^3" } };
const earlier = { name: packageName, version: "0.9.0", deprecated: "" };
const original = {
  _id: packageName,
  name: packageName,
  _rev: "1-abc",
  "dist-tags": { latest: stable.version, next: preview.version },
  maintainers: [{ name: "acme" }],
  versions: { [earlier.version]: earlier, [stable.version]: stable, [preview.version]: preview },
};
const deprecated = {
  ...original,
  versions: { [earlier.version]: { ...earlier, deprecated: message }, [stable.version]: stable, [preview.version]: { ...preview, deprecated: message } },
};
const read = "GET /@acme%2fsite?write=true";
const write = "PUT /@acme%2fsite";
const remove = "DELETE /@acme%2fsite/-rev/1-abc";
const policy = "You can no longer unpublish this package.\nFailed criteria:\nhas too many downloads";

const requests: Array<string> = [];
const approvals: Array<string> = [];
const bodies: Array<unknown> = [];
let answer: (request: string) => Response;
const serve = () =>
  Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    fetch: async (request) => {
      const { pathname, search } = new URL(request.url);
      const key = `${request.method} ${pathname}${search}`;
      requests.push(key);
      if (!Option.contains(bearerOf(request), account.token) || !Option.contains(headerOf(request, "npm-auth-type"), "web"))
        return json({ error: "Wrong account" }, 401);
      for (const value of Option.toArray(headerOf(request, "npm-otp"))) approvals.push(`${key} ${value}`);
      if (request.method === "PUT") bodies.push(bodyOf(Schema.Unknown, await request.text()));
      return answer(key);
    },
  });
let server: ReturnType<typeof serve>;

beforeEach(() => {
  requests.length = 0;
  approvals.length = 0;
  bodies.length = 0;
  answer = () => json({}, 500);
  server = serve();
  expect(server.url.hostname).toBe("127.0.0.1");
});
afterEach(async () => {
  await server.stop(true);
});

const run = <A>(call: (registry: INpmRegistry) => Effect.fn.Return<A, RegistryRequestFailed>) =>
  Effect.runPromise(
    pipe(
      Effect.gen(function* () {
        return yield* call(yield* NpmRegistry);
      }),
      Effect.provide(npmRegistryLayer(server.url.origin)),
      Effect.result,
    ),
  );

const deprecate = (maybeOtp = acting.maybeOtp) => run((npm) => npm.deprecate({ ...acting, maybeOtp, message }));
const unpublish = () => run((npm) => npm.unpublish(acting));

test("deprecates only releases without notices and rereads the full document on replay", async () => {
  let document: unknown = original;
  answer = (key) => {
    if (key === read) return json(document);
    if (key !== write) return json({}, 500);
    document = bodies.at(-1);
    return json({ ok: true });
  };
  expect(await deprecate()).toEqual(Result.succeed({ status: "done", value: "deprecated" }));
  expect(bodies).toEqual([deprecated]);
  expect(await deprecate()).toEqual(Result.succeed({ status: "done", value: "alreadyDeprecated" }));
  expect(requests).toEqual([read, write, read]);
  expect(approvals).toEqual([]);
});

test("resuming a security-key challenge uses the current revision and the approval only on that attempt", async () => {
  const authUrl = "https://www.npmjs.com/auth/cli/1";
  const doneUrl = `${server.url.origin}/-/v1/done?authId=1`;
  answer = (key) => (key === read ? json(original) : json({ authUrl, doneUrl }, 401));
  expect(await deprecate()).toEqual(Result.succeed({ status: "secondFactorRequired", pageUrl: authUrl, resultUrl: doneUrl }));
  expect(approvals).toEqual([]);
  answer = (key) => (key === read ? json({ ...original, _rev: "2-def" }) : json({ ok: true }));
  expect(await deprecate(Option.some(otp))).toEqual(Result.succeed({ status: "done", value: "deprecated" }));
  expect(requests).toEqual([read, write, read, write]);
  expect(bodies).toEqual([deprecated, { ...deprecated, _rev: "2-def" }]);
  expect(approvals).toEqual([`${read} ${otp}`, `${write} ${otp}`]);
});

test.each([
  { name: "absent", response: () => json({}, 404) },
  { name: "unpublished", response: () => json({ _rev: "2-def", time: { unpublished: {} } }) },
])("deprecation of an $name package returns missing without writing", async ({ response }) => {
  answer = response;
  expect(await deprecate()).toEqual(Result.succeed({ status: "done", value: "missing" }));
  expect(requests).toEqual([read]);
});

test.each([
  { name: "wrong package", document: { ...original, name: "other" } },
  { name: "wrong id", document: { ...original, _id: "other" } },
  { name: "wrong release", document: { ...original, versions: { "1.0.0": preview } } },
  { name: "no releases", document: { ...original, versions: {} } },
  { name: "unreadable revision", document: { ...original, _rev: { token: account.token } } },
])("a $name response fails without writing or quoting the document", async ({ document }) => {
  answer = () => json(document);
  const result = await deprecate();
  expect(result._tag).toBe("Failure");
  if (Result.isFailure(result)) expect(result.failure.message).not.toContain(account.token);
  expect(requests).toEqual([read]);
});

test("a blank notice cannot undo a deprecation", async () => {
  expect((await run((npm) => npm.deprecate({ ...acting, message: "  " })))._tag).toBe("Failure");
  expect(requests).toEqual([]);
});

test.each([{ denied: read }, { denied: write }])("a denied $denied fails once without repeating credentials", async ({ denied }) => {
  answer = (key) => (key === denied ? json({ error: `${account.token} ${otp}` }, 403) : json(original));
  const result = await deprecate(Option.some(otp));
  expect(result._tag).toBe("Failure");
  if (Result.isFailure(result)) {
    expect(result.failure.detail).toBe("it answered 403");
    expect(result.failure.signInExpired).toBe(false);
  }
  expect(requests).toEqual(denied === read ? [read] : [read, write]);
});

test("a conflicting PUT is never repeated with a stale revision", async () => {
  answer = (key) => (key === read ? json(original) : json({}, 409));
  expect((await deprecate())._tag).toBe("Failure");
  expect(requests).toEqual([read, write]);
  answer = () => json({ ...deprecated, _rev: "2-def" });
  expect(await deprecate()).toEqual(Result.succeed({ status: "done", value: "alreadyDeprecated" }));
  expect(requests).toEqual([read, write, read]);
});

test.each([{ status: 400 }, { status: 405 }])("npm policy ($status) retains typed criteria until a caller retries", async ({ status }) => {
  answer = (key) => (key === read ? json(original) : json({ error: policy }, status));
  expect(await unpublish()).toEqual(Result.succeed({ status: "done", value: { status: "refusedByPolicy", criteria: ["has too many downloads"] } }));
  expect(requests).toEqual([read, remove]);
  answer = (key) => (key === read ? json({ ...original, _rev: "2-def" }) : json({ ok: true }));
  expect(await unpublish()).toEqual(Result.succeed({ status: "done", value: { status: "unpublished" } }));
  expect(requests).toEqual([read, remove, read, "DELETE /@acme%2fsite/-rev/2-def"]);
});

test.each([
  { status: 401, error: policy },
  { status: 403, error: policy },
  { status: 405, error: "Method not allowed" },
  { status: 405, error: "You can no longer unpublish this package using this token" },
  { status: 429, error: policy },
  { status: 503, error: policy },
])("a $status failure is distinct from an unpublish policy hold", async ({ status, error }) => {
  answer = (key) => (key === read ? json(original) : json({ error }, status));
  const result = await unpublish();
  expect(result._tag).toBe("Failure");
  if (Result.isFailure(result)) expect(result.failure.signInExpired).toBe(status === 401);
  expect(requests).toEqual([read, remove]);
});

test("an unpublish denial cannot expose credentials", async () => {
  answer = (key) => (key === read ? json(original) : json({ error: `Forbidden: ${account.token}` }, 403));
  const result = await unpublish();
  expect(result._tag).toBe("Failure");
  if (Result.isFailure(result)) expect(result.failure.detail).toBe("it answered 403");
  expect(requests).toEqual([read, remove]);
});

test("a policy criterion cannot expose credentials", async () => {
  answer = (key) => (key === read ? json(original) : json({ error: `${policy}, ${otp}` }, 405));
  const result = await run((npm) => npm.unpublish({ ...acting, maybeOtp: Option.some(otp) }));
  expect(result).toEqual(Result.succeed({ status: "done", value: { status: "refusedByPolicy", criteria: [] } }));
  expect(requests).toEqual([read, remove]);
});

test("a package gone between the read and the write stays missing", async () => {
  answer = (key) => (key === read ? json(original) : json({}, 404));
  expect(await deprecate()).toEqual(Result.succeed({ status: "done", value: "missing" }));
  expect(await unpublish()).toEqual(Result.succeed({ status: "done", value: { status: "missing" } }));
  expect(requests).toEqual([read, write, read, remove]);
});
