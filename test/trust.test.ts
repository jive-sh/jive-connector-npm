import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { Effect, Option, pipe, Result } from "effect";
import { npmRegistryLayer } from "../src/component/npm/impl";
import { NpmRegistry, type INpmRegistry, type RegistryRequestFailed } from "../src/component/npm/interface";
import { json } from "./json";

const ACCOUNT_TOKEN = "the-organization-ci-token";
const claims = { provider: "github" as const, repository: { owner: "jive-sh", name: "example" }, workflowFile: "pipeline.yml", environment: "latest" };

describe("npm refusing the connection's token on a trusted-publisher call", () => {
  /** The status every trust call answers, as npm does for a granular access token that bypasses two-factor authentication. */
  let status = 403;
  const serve = () =>
    Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      fetch: (request) =>
        /^\/-\/package\/[^/]+\/trust(?:\/[^/]+)?$/.test(new URL(request.url).pathname)
          ? json({ error: "Forbidden" }, status)
          : new Response("Not found", { status: 404 }),
    });
  let server: ReturnType<typeof serve>;
  beforeAll(() => {
    server = serve();
  });
  afterAll(() => server.stop(true));

  /** What the call failed with, in its own words. */
  const failure = async (use: (npm: INpmRegistry) => Effect.fn.Return<unknown, RegistryRequestFailed>) => {
    const result = await Effect.runPromise(
      pipe(
        Effect.gen(function* () {
          return yield* use(yield* NpmRegistry);
        }),
        Effect.provide(npmRegistryLayer(server.url.origin)),
        Effect.result,
      ),
    );
    return Result.isFailure(result) ? result.failure.message : "it succeeded";
  };
  const input = { packageName: "example", account: { token: ACCOUNT_TOKEN }, maybeOtp: Option.none() };

  test.each([
    { name: "listing", call: (npm: INpmRegistry) => npm.listTrustedPublishers(input), operation: "list the trusted publishers of example" },
    { name: "verifying", call: (npm: INpmRegistry) => npm.hasTrustedPublisher({ ...input, claims }), operation: "verify the trusted publisher of example" },
    { name: "adding", call: (npm: INpmRegistry) => npm.addTrustedPublisher({ ...input, claims }), operation: "add a trusted publisher to example" },
    {
      name: "removing",
      call: (npm: INpmRegistry) => npm.removeTrustedPublisher({ ...input, id: "trust-1" }),
      operation: "remove trusted publisher trust-1 from example",
    },
  ])("$name says npm refuses the token and how a person sets the publisher up", async ({ call, operation }) => {
    status = 403;
    const message = await failure(call);
    expect(message).toStartWith(`npm registry: could not ${operation}: npm answered 403 to the connection's token.`);
    expect(message).toContain("granular access token that bypasses two-factor authentication");
    expect(message).toContain("https://docs.npmjs.com/cli/v11/commands/npm-trust/#prerequisites");
    expect(message).toContain('"Set up trusted publishing"');
    expect(message).not.toContain(ACCOUNT_TOKEN);
  });

  test("any other refusal names npm's status and npm's own words", async () => {
    status = 500;
    expect(await failure((npm) => npm.listTrustedPublishers(input))).toBe(
      'npm registry: could not list the trusted publishers of example: it answered 500, saying "Forbidden"',
    );
    status = 403;
  });
});
