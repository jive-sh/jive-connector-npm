import { v } from "convex/values";
import { packageRegistry } from "jive-abstract-resource-provider-package-registry";
import type { Doc } from "./_generated/dataModel";
import { internalMutation, internalQuery, mutation, query, type QueryCtx } from "./_generated/server";
import { trustRequest, trustSetupArgs, trustTarget, type TrustTarget } from "./trustState";
import { EVERY_RESOURCE_TYPE } from "./npm/credential";
import { isPackageName } from "./npm/names";

const requestId = v.id("trustRequests");
const requestArgs = { ...trustSetupArgs, requestId };
const connectionArgs = { organization: v.string(), connection: v.string() };
const packageRow = (ctx: QueryCtx, name: string) =>
  ctx.db.query("packages").withIndex("by_package_name", (q) => q.eq("packageName", name)).unique();

/**
 * Trust setup runs outside the connector's own gate, so it checks what the gate would: the organization's own npm
 * connection, serving packages. A connection stored before resources could be checked serves every type.
 */
function allowsPackageTrust(row: Doc<"connections">, organization: string) {
  return row.organization === organization && row.system === "npm" && !row.shared &&
    (row.resources !== undefined ? row.resources : EVERY_RESOURCE_TYPE).some(({ provider, resourceType }) => provider === packageRegistry.kind && resourceType === "package");
}

async function exactTargets(ctx: QueryCtx, args: { organization: string; connection: string; targets: TrustTarget[] }) {
  const id = ctx.db.normalizeId("connections", args.connection);
  const connection = id === null ? null : await ctx.db.get(id);
  if (id === null || connection === null || !allowsPackageTrust(connection, args.organization)) return [];
  const results = await Promise.all(args.targets.map(async (target) => {
    if (!isPackageName(target.packageName) || !/^\d{1,20}$/.test(target.repositoryId) ||
      !/^[\w.-]+$/.test(target.repository.owner) || !/^[\w.-]+$/.test(target.repository.name) ||
      !/^[\w.-]+$/.test(target.environment) ||
      (!connection.reach.includes("*") && !connection.reach.includes(target.repository.owner.toLowerCase()))) return [];
    const grants = await ctx.db.query("grants").withIndex("by_connection_and_holder", (q) =>
      q.eq("connection", id).eq("holder", `repository:${target.repositoryId}`)).collect();
    if (!grants.some((grant) => grant.resourceType === "package" && grant.permission === "publish" && grant.names === "resource" &&
      grant.instance === target.packageName && grant.organization === undefined && grant.immutableId === undefined)) return [];
    const record = await packageRow(ctx, target.packageName);
    const reserved = await ctx.db.query("packageReservations").withIndex("by_package_name", (q) => q.eq("packageName", target.packageName)).unique();
    if ((record !== null && record.codeRepositoryId !== target.repositoryId) ||
      (reserved !== null && reserved.codeRepositoryId !== target.repositoryId)) return [];
    const verified = record?.verifiedPublishers?.some((publisher) =>
      publisher.repository.owner.toLowerCase() === target.repository.owner.toLowerCase() &&
      publisher.repository.name.toLowerCase() === target.repository.name.toLowerCase() &&
      publisher.environment === target.environment) ?? false;
    return [{ ...target, verified }];
  }));
  return results.flat();
}

/** Only the installing app can reach the component. Its owner-facing wrapper supplies the audited repository tuples. */
export const targets = query({
  args: { ...connectionArgs, targets: v.array(trustTarget) },
  handler: exactTargets,
});

/** The installing organization can seed its reviewed exact grants without replacing existing ones. */
export const ensureAuditedGrants = mutation({
  args: { ...connectionArgs, targets: v.array(trustTarget) },
  returns: v.number(),
  handler: async (ctx, args) => {
    const connection = ctx.db.normalizeId("connections", args.connection);
    const account = connection === null ? null : await ctx.db.get(connection);
    if (connection === null || account === null || !allowsPackageTrust(account, args.organization) ||
      args.targets.length > 80 || new Set(args.targets.map(({ packageName }) => packageName)).size !== args.targets.length) {
      throw new Error("The audited npm package grants are unavailable.");
    }
    let count = 0;
    for (const target of args.targets) {
      if (!isPackageName(target.packageName) || !/^\d{1,20}$/.test(target.repositoryId) ||
        (!account.reach.includes("*") && !account.reach.includes(target.repository.owner.toLowerCase()))) {
        throw new Error("The audited npm package is outside the connection's scope.");
      }
      const ready = await packageRow(ctx, target.packageName);
      const reserved = await ctx.db.query("packageReservations").withIndex("by_package_name", (q) => q.eq("packageName", target.packageName)).unique();
      if ((ready !== null && ready.codeRepositoryId !== target.repositoryId) ||
        (reserved !== null && reserved.codeRepositoryId !== target.repositoryId)) {
        throw new Error("An audited npm package is bound to a different repository.");
      }
      const holder = `repository:${target.repositoryId}`;
      const grants = await ctx.db.query("grants").withIndex("by_connection_and_holder", (q) =>
        q.eq("connection", connection).eq("holder", holder)).collect();
      if (grants.some((grant) => grant.resourceType === "package" && grant.permission === "publish" &&
        grant.names === "resource" && grant.instance === target.packageName && grant.immutableId === undefined &&
        grant.organization === undefined)) continue;
      await ctx.db.insert("grants", { connection, holder, resourceType: "package", instance: target.packageName, permission: "publish", names: "resource" });
      count++;
    }
    return count;
  },
});

async function activeRequest(ctx: QueryCtx, organization: string, firstRelease?: true) {
  const rows = await ctx.db.query("trustRequests").withIndex("by_organization", (q) => q.eq("organization", organization)).collect();
  return rows.find((row) => row.firstRelease === firstRelease && row.expiresAt > Date.now()) ?? null;
}

export const active = query({
  args: trustSetupArgs,
  handler: async (ctx, args) => {
    const row = await activeRequest(ctx, args.organization, args.firstRelease);
    return row?.owner === args.owner && row.connection === args.connection ? row._id : null;
  },
});

export const install = internalMutation({
  args: trustRequest,
  handler: async (ctx, args) => {
    if (await activeRequest(ctx, args.organization, args.firstRelease) !== null) return null;
    if (args.firstRelease && args.targets.length !== 1) return null;
    const id = ctx.db.normalizeId("connections", args.connection);
    const connection = id === null ? null : await ctx.db.get(id);
    if (connection?.organization !== args.organization || connection.account.name !== args.account) return null;
    const current = await exactTargets(ctx, args);
    if (current.length !== args.targets.length || current.some(({ verified }) => verified)) return null;
    return await ctx.db.insert("trustRequests", args);
  },
});

export const connectedAccount = internalQuery({
  args: connectionArgs,
  handler: async (ctx, args) => {
    const id = ctx.db.normalizeId("connections", args.connection);
    const row = id === null ? null : await ctx.db.get(id);
    if (row === null || !allowsPackageTrust(row, args.organization)) return null;
    return { name: row.account.name };
  },
});

export const lock = internalMutation({
  args: { ...requestArgs, leaseId: v.string() },
  handler: async (ctx, args) => {
    const row = await ctx.db.get(args.requestId);
    if (row === null || row.owner !== args.owner || row.connection !== args.connection ||
      row.organization !== args.organization || row.firstRelease !== args.firstRelease) return null;
    const now = Date.now();
    if (row.expiresAt <= now) return null;
    if (row.lease !== undefined && row.lease.until > now) return { locked: false as const, account: row.account, count: row.targets.length };
    await ctx.db.patch(row._id, { lease: { id: args.leaseId, until: now + 75_000 } });
    return { locked: true as const, row };
  },
});

export const save = internalMutation({
  args: { requestId, leaseId: v.string(), secret: trustRequest.secret },
  handler: async (ctx, args) => {
    const row = await ctx.db.get(args.requestId);
    if (row?.lease?.id !== args.leaseId) return false;
    await ctx.db.patch(row._id, { secret: args.secret, lease: undefined });
    return true;
  },
});

export const remove = internalMutation({
  args: { requestId, leaseId: v.optional(v.string()) },
  handler: async (ctx, args) => {
    const row = await ctx.db.get(args.requestId);
    if (row === null || (args.leaseId === undefined
      ? row.expiresAt > Date.now() || (row.lease?.until ?? 0) > Date.now()
      : row.lease?.id !== args.leaseId)) return null;
    await ctx.db.delete(row._id);
    return row;
  },
});

export const record = internalMutation({
  args: { requestId, leaseId: v.string(), target: trustTarget },
  handler: async (ctx, { requestId: id, leaseId, target }) => {
    const pending = await ctx.db.get(id);
    if (pending?.lease?.id !== leaseId || pending.expiresAt <= Date.now()) return false;
    if ((await exactTargets(ctx, { ...pending, targets: [target] })).length !== 1) return false;
    const existing = await packageRow(ctx, target.packageName);
    const now = Date.now();
    const publishers = (existing?.trustedPublishers ?? []).filter(({ environment }) => environment !== target.environment);
    const verified = (existing?.verifiedPublishers ?? []).filter(({ environment }) => environment !== target.environment);
    const patch = {
      trustedPublishers: [...publishers, { environment: target.environment, registeredAt: now }],
      verifiedPublishers: [...verified, { repository: target.repository, environment: target.environment, registeredAt: now }],
      lastProvisionedAt: now,
    };
    if (existing === null) await ctx.db.insert("packages", { packageName: target.packageName, codeRepositoryId: target.repositoryId, ...patch });
    else await ctx.db.patch(existing._id, patch);
    return true;
  },
});
