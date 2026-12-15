import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { Effect, pipe } from "effect";
import { npmRegistryLayer } from "../src/component/npm/impl";
import { NpmRegistry, type INpmRegistry } from "../src/component/npm/interface";

const ACCOUNT_TOKEN = "the-organization-ci-token";
const claims = { provider: "github" as const, repository: { owner: "jive-sh", name: "example" }, workflowFile: "pipeline.yml", environment: "latest" };

describe("npm refusing the connection's token on a trusted-publisher call", () => {
  /** The status every trust call answers, as npm does for a granular access token that bypasses two-factor authentication. */
  let status = 403;
  let server: ReturnType<typeof Bun.serve>;

  beforeAll(() => {
    server = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      fetch(request) {
        const url = new URL(request.url);
        if (!/^\/-\/package\/[^/]+\/trust(?:\/[^/]+)?$/.test(url.pathname)) return new Response("Not found", { status: 404 });
        return Response.json({ error: "Forbidden" }, { status });
      },
    });
  });
  afterAll(() => server.stop(true));

  const run = <A>(use: (npm: INpmRegistry) => Effect.Effect<A, unknown>) => Effect.runPromise(pipe(
    Effect.gen(function* () {
      return yield* use(yield* NpmRegistry);
    }),
    Effect.provide(npmRegistryLayer(`http://127.0.0.1:${server.port}`)),
    Effect.result,
  ));
  const input = { packageName: "example", account: { token: ACCOUNT_TOKEN } };

  test.each([
    { name: "listing", call: (npm: INpmRegistry) => Effect.gen(() => npm.listTrustedPublishers(input)), operation: "list the trusted publishers of example" },
    { name: "verifying", call: (npm: INpmRegistry) => Effect.gen(() => npm.hasTrustedPublisher({ ...input, claims })), operation: "verify the trusted publisher of example" },
    { name: "adding", call: (npm: INpmRegistry) => Effect.gen(() => npm.addTrustedPublisher({ ...input, claims })), operation: "add a trusted publisher to example" },
    { name: "removing", call: (npm: INpmRegistry) => Effect.gen(() => npm.removeTrustedPublisher({ ...input, id: "trust-1" })), operation: "remove trusted publisher trust-1 from example" },
  ])("$name says npm refuses the token and how a person sets the publisher up", async ({ call, operation }) => {
    status = 403;
    const result = await run(call);
    expect(result._tag).toBe("Failure");
    const message = result._tag === "Failure" ? (result.failure as Error).message : "";
    expect(message).toStartWith(`npm registry: could not ${operation}: npm answered 403 to the connection's token.`);
    expect(message).toContain("granular access token that bypasses two-factor authentication");
    expect(message).toContain("https://docs.npmjs.com/cli/v11/commands/npm-trust/#prerequisites");
    expect(message).toContain("\"Set up trusted publishing\"");
    expect(message).not.toContain(ACCOUNT_TOKEN);
  });

  test("any other refusal still names only npm's status", async () => {
    status = 500;
    const result = await run((npm) => Effect.gen(() => npm.listTrustedPublishers(input)));
    expect(result._tag === "Failure" ? (result.failure as Error).message : "").toBe("npm registry: could not list the trusted publishers of example: it answered 500");
    status = 403;
  });
});
