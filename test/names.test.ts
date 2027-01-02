import { afterAll, beforeAll, beforeEach, expect, test } from "bun:test";
import { Effect, Option, pipe } from "effect";
import { npmRegistryLayer } from "../src/component/npm/impl";
import { NpmRegistry, type INpmRegistry, type RegistryRequestFailed } from "../src/component/npm/interface";
import { isOrganizationName, isPackageName, repositoryNameOf } from "../src/component/npm/names";

/**
 * The npm client on its own, with none of the checks in front of it: no name npm gives no package reaches a URL. The
 * registry is a fake served by this process.
 */

const requests: Array<string> = [];
const serve = () =>
  Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    fetch: (request) => {
      requests.push(`${request.method} ${new URL(request.url).pathname}`);
      return new Response("no", { status: 500 });
    },
  });
let server: ReturnType<typeof serve>;

beforeAll(() => {
  server = serve();
});
afterAll(async () => {
  await server.stop(true);
});
beforeEach(() => {
  requests.length = 0;
});

const acting = { account: { token: "npm-token" }, maybeOtp: Option.none() };
const claims = { provider: "github" as const, repository: { owner: "acme", name: "docs" }, workflowFile: "pipeline.yml", environment: "latest" };

type Call = (npm: INpmRegistry, packageName: string) => Effect.fn.Return<unknown, RegistryRequestFailed>;
/** Every call of the client that puts a package's name in a URL. */
const calls: ReadonlyArray<{ readonly name: string; readonly call: Call }> = [
  { name: "deprecate", call: (npm, packageName) => npm.deprecate({ packageName, ...acting, message: "Retired" }) },
  { name: "unpublish", call: (npm, packageName) => npm.unpublish({ packageName, ...acting }) },
  { name: "maintainers", call: (npm, packageName) => npm.maintainers(packageName) },
  {
    name: "publishPlaceholder",
    call: (npm, packageName) => npm.publishPlaceholder({ packageName, ...acting, access: "public", version: "0.0.0", description: "" }),
  },
  { name: "listTrustedPublishers", call: (npm, packageName) => npm.listTrustedPublishers({ packageName, ...acting }) },
  { name: "addTrustedPublisher", call: (npm, packageName) => npm.addTrustedPublisher({ packageName, ...acting, claims }) },
  { name: "removeTrustedPublisher", call: (npm, packageName) => npm.removeTrustedPublisher({ packageName, ...acting, id: "trust-1" }) },
  { name: "exchangeIdToken", call: (npm, packageName) => npm.exchangeIdToken({ packageName, idToken: "id-token" }) },
  { name: "access", call: (npm, packageName) => npm.access({ packageName, ...acting }) },
  { name: "setAccess", call: (npm, packageName) => npm.setAccess({ packageName, ...acting, access: "public" }) },
];

const run = (call: Call, packageName: string) =>
  Effect.runPromise(
    pipe(
      Effect.gen(function* () {
        yield* call(yield* NpmRegistry, packageName);
      }),
      Effect.provide(npmRegistryLayer(server.url.origin)),
      Effect.match({ onFailure: ({ message }) => message, onSuccess: () => "succeeded" }),
    ),
  );

const NAMES_OF_ANOTHER = [
  "@acme/x/../@acme%2fsite",
  "@acme/x/%2e%2e/@acme%2fsite",
  "@acme/x\\..\\@acme%2fsite",
  "@acme%2fsite",
  "@acme\\site",
  "@acme/site?x",
  "@acme/site#x",
  "@acme/si\tte",
  "@acme/Site",
  "JSONStream",
  ".",
  "..",
  "",
];

test.each([...calls])("$name sends nothing for a name npm gives no package", async ({ call }) => {
  for (const name of NAMES_OF_ANOTHER) expect(await run(call, name)).toContain("that isn't a name npm gives a package");
  expect(requests).toEqual([]);
});

test.each([...calls])("$name reaches the package's own URL", async ({ call }) => {
  for (const [name, segment] of [
    ["@acme/site", "@acme%2fsite"],
    ["site", "site"],
    ["@acme.dance/a-b_c.d", "@acme.dance%2fa-b_c.d"],
  ] as const) {
    requests.length = 0;
    await run(call, name);
    expect(requests).toHaveLength(1);
    expect(requests.flatMap((request) => request.split("/"))).toContain(segment);
  }
});

test("a package's name is one npm gives a new package", () => {
  for (const name of ["site", "@acme/site", "@acme.dance/jive-test-package", "jive-abstract-connector"]) expect(isPackageName(name)).toBe(true);
  for (const name of NAMES_OF_ANOTHER) expect(isPackageName(name)).toBe(false);
});

test("a GitHub repository is an owner and a name, and nothing more", () => {
  expect(repositoryNameOf("acme/site")).toEqual(Option.some({ owner: "acme", name: "site" }));
  for (const text of ["", "acme", "/site", "acme/", "/", "acme/site/x"]) expect(repositoryNameOf(text)).toEqual(Option.none());
});

test("an organization's name is no path", () => {
  for (const name of ["acme", "acme.dance", "jive-sh"]) expect(isOrganizationName(name)).toBe(true);
  for (const name of [".", "..", "", "a/b", "a%2fb", "a\\b", "@acme", "Acme", "a?b", "a#b"]) expect(isOrganizationName(name)).toBe(false);
});
