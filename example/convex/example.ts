import { v } from "convex/values";
import { npmBlob } from "jive-connector-npm";
import { components } from "./_generated/api";
import { env, internalAction, internalQuery } from "./_generated/server";

const organization = "npm-connector-example";
const npm = components.packageRegistryNpm;
/** How long the fixture's session lasts: longer than the audit's calls. */
const FIXTURE_SESSION_MS = 60 * 60 * 1000;

/** The audit fixture exercises the component against a registry owned by the test process. */
export const ensureInstance = internalAction({
  args: {
    instance: v.object({ packageName: v.string() }),
    caller: v.object({
      codeRepository: v.object({ id: v.string(), owner: v.string(), name: v.string() }),
      environment: v.string(),
      workflowFile: v.string(),
    }),
    account: v.object({ token: v.string() }),
  },
  handler: async (ctx, { instance: { packageName }, caller, account }) => {
    const url = env.NPM_REGISTRY_URL === undefined ? null : new URL(env.NPM_REGISTRY_URL);
    if (url?.protocol !== "http:" || url.hostname !== "127.0.0.1") {
      throw new Error("the npm audit fixture requires a loopback registry");
    }
    // A fixture can't approve npm's browser login, so it stores its token the way the device sign-in stores that login's session.
    const signedIn = await ctx.runAction(npm.connection.connect, {
      organization, reach: ["*"], requested: [{ provider: "package-registry", resourceType: "package" }],
      blob: npmBlob({ token: account.token, endable: false, sessionExpiresAt: Date.now() + FIXTURE_SESSION_MS }),
    });
    if (signedIn.status !== "connected") return signedIn;
    const { connection } = signedIn;
    const { id, owner, name } = caller.codeRepository;
    const holder = `repository:${id}`;
    await ctx.runMutation(npm.connection.allow, {
      organization, connection, holder,
      grants: [{ resourceType: "package", instance: packageName, permission: "publish" }],
    });
    const result = await ctx.runAction(npm.packages.create, {
      connection, caller: { organization, holder },
      spec: {
        name: packageName, access: "public",
        publishers: [{ repository: { owner, name }, workflowFile: caller.workflowFile, environment: caller.environment }],
      },
    });
    if (result.status !== "ready") return result;
    const instanceId = await ctx.runQuery(npm.resource.instanceId, { packageName });
    if (instanceId === null) throw new Error("a ready npm package has no provisioning row");
    return { status: "ready" as const, instanceId, instance: { packageName } };
  },
});

export const packagesOfCodeRepositories = internalQuery({
  args: { codeRepositoryIds: v.array(v.string()) },
  handler: (ctx, args) => ctx.runQuery(npm.resource.packagesOfCodeRepositories, args),
});
