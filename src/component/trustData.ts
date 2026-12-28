import { v } from "convex/values";
import { Array as Arr, Option, Struct } from "effect";
import { packageRegistry } from "jive-resource-provider-package-registry";
import type { Doc, Id } from "./_generated/dataModel";
import { internalMutation, internalQuery, mutation, query, type QueryCtx } from "./_generated/server";
import { trustRequest, trustSetupArgs, trustTarget, type TrustTarget } from "./trustState";
import { EVERY_RESOURCE_TYPE } from "./npm/credential";
import { isPackageName } from "./npm/names";

const requestId = v.id("trustRequests");
const requestArgs = { ...trustSetupArgs, requestId };
const connectionArgs = { organization: v.string(), connection: v.string() };
const packageRow = async (ctx: QueryCtx, name: string) =>
  Option.fromNullOr(
    await ctx.db
      .query("packages")
      .withIndex("by_package_name", (q) => q.eq("packageName", name))
      .unique(),
  );
const reservationRow = async (ctx: QueryCtx, name: string) =>
  Option.fromNullOr(
    await ctx.db
      .query("packageReservations")
      .withIndex("by_package_name", (q) => q.eq("packageName", name))
      .unique(),
  );

/**
 * Trust setup runs outside the connector's own gate, so it checks what the gate would: the organization's own npm
 * connection, serving packages. A connection stored before resources could be checked serves every type.
 */
function allowsPackageTrust(row: Doc<"connections">, organization: string) {
  return (
    row.organization === organization &&
    row.system === "npm" &&
    !Option.contains(Option.fromUndefinedOr(row.shared), true) &&
    Option.getOrElse(Option.fromUndefinedOr(row.resources), () => EVERY_RESOURCE_TYPE).some(
      ({ provider, resourceType }) => provider === packageRegistry.kind && resourceType === "package",
    )
  );
}

/** The organization's own npm connection of that id, if it serves packages. */
async function trustedConnection(ctx: QueryCtx, args: { organization: string; connection: string }) {
  const maybeId = Option.fromNullOr(ctx.db.normalizeId("connections", args.connection));
  if (Option.isNone(maybeId)) return Option.none();
  return Option.filter(Option.fromNullOr(await ctx.db.get(maybeId.value)), (row) => allowsPackageTrust(row, args.organization));
}

/** Whether the package is bound to, or reserved for, another repository. */
async function isBoundElsewhere(ctx: QueryCtx, target: TrustTarget) {
  const isElsewhere = (row: { readonly codeRepositoryId: string }) => row.codeRepositoryId !== target.repositoryId;
  return Option.exists(await packageRow(ctx, target.packageName), isElsewhere) || Option.exists(await reservationRow(ctx, target.packageName), isElsewhere);
}

/** Whether the grant lets its holder publish exactly this package. One limited to an organization or a lasting id is not such a grant. */
const grantsPublishing = (grant: Doc<"grants">, packageName: string) =>
  grant.resourceType === "package" &&
  grant.permission === "publish" &&
  grant.names === "resource" &&
  grant.instance === packageName &&
  Option.isNone(Option.fromUndefinedOr(grant.organization)) &&
  Option.isNone(Option.fromUndefinedOr(grant.immutableId));

const grantsOf = (ctx: QueryCtx, connection: Id<"connections">, holder: string) =>
  ctx.db
    .query("grants")
    .withIndex("by_connection_and_holder", (q) => q.eq("connection", connection).eq("holder", holder))
    .take(512);

async function exactTargets(ctx: QueryCtx, args: { organization: string; connection: string; targets: TrustTarget[] }) {
  const maybeConnection = await trustedConnection(ctx, args);
  if (Option.isNone(maybeConnection)) return [];
  const connection = maybeConnection.value;
  const results = await Promise.all(
    args.targets.map(async (target) => {
      if (
        !isPackageName(target.packageName) ||
        !/^\d{1,20}$/.test(target.repositoryId) ||
        !/^[\w.-]+$/.test(target.repository.owner) ||
        !/^[\w.-]+$/.test(target.repository.name) ||
        !/^[\w.-]+$/.test(target.environment) ||
        (!connection.reach.includes("*") && !connection.reach.includes(target.repository.owner.toLowerCase()))
      )
        return [];
      const grants = await grantsOf(ctx, connection._id, `repository:${target.repositoryId}`);
      if (!grants.some((grant) => grantsPublishing(grant, target.packageName)) || (await isBoundElsewhere(ctx, target))) return [];
      const maybePublishers = Option.flatMap(await packageRow(ctx, target.packageName), (row) => Option.fromUndefinedOr(row.verifiedPublishers));
      const verified = Option.exists(maybePublishers, (publishers) =>
        publishers.some(
          (publisher) =>
            publisher.repository.owner.toLowerCase() === target.repository.owner.toLowerCase() &&
            publisher.repository.name.toLowerCase() === target.repository.name.toLowerCase() &&
            publisher.environment === target.environment,
        ),
      );
      return [{ ...target, verified }];
    }),
  );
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
    const maybeAccount = await trustedConnection(ctx, args);
    if (Option.isNone(maybeAccount) || args.targets.length > 80 || new Set(args.targets.map(({ packageName }) => packageName)).size !== args.targets.length) {
      throw new Error("The audited npm package grants are unavailable.");
    }
    const account = maybeAccount.value;
    let count = 0;
    for (const target of args.targets) {
      if (
        !isPackageName(target.packageName) ||
        !/^\d{1,20}$/.test(target.repositoryId) ||
        (!account.reach.includes("*") && !account.reach.includes(target.repository.owner.toLowerCase()))
      ) {
        throw new Error("The audited npm package is outside the connection's scope.");
      }
      if (await isBoundElsewhere(ctx, target)) throw new Error("An audited npm package is bound to a different repository.");
      const holder = `repository:${target.repositoryId}`;
      if ((await grantsOf(ctx, account._id, holder)).some((grant) => grantsPublishing(grant, target.packageName))) continue;
      await ctx.db.insert("grants", {
        connection: account._id,
        holder,
        resourceType: "package",
        instance: target.packageName,
        permission: "publish",
        names: "resource",
      });
      count++;
    }
    return count;
  },
});

/** Whether a request, or a call about one, is for a package's first release: the two kinds never share a request. */
const isFirstRelease = (request: Pick<Doc<"trustRequests">, "firstRelease">): boolean => Option.isSome(Option.fromUndefinedOr(request.firstRelease));

async function activeRequest(ctx: QueryCtx, asked: Pick<Doc<"trustRequests">, "organization" | "firstRelease">) {
  const rows = await ctx.db
    .query("trustRequests")
    .withIndex("by_organization_and_expires_at", (q) => q.eq("organization", asked.organization).gt("expiresAt", Date.now()))
    .take(64);
  return Arr.findFirst(rows, (row) => isFirstRelease(row) === isFirstRelease(asked));
}

/** Whether `leaseId` is the lease that stands on the request. */
const holds = (row: Doc<"trustRequests">, leaseId: string): boolean => Option.exists(Option.fromUndefinedOr(row.lease), ({ id }) => id === leaseId);
const isLeased = (row: Doc<"trustRequests">, now: number): boolean => Option.exists(Option.fromUndefinedOr(row.lease), ({ until }) => until > now);

export const active = query({
  args: trustSetupArgs,
  handler: async (ctx, args) => {
    const maybeRow = Option.filter(await activeRequest(ctx, args), (row) => row.owner === args.owner && row.connection === args.connection);
    if (Option.isNone(maybeRow)) return;
    return maybeRow.value._id;
  },
});

export const install = internalMutation({
  args: trustRequest,
  handler: async (ctx, args) => {
    if (Option.isSome(await activeRequest(ctx, args))) return;
    if (isFirstRelease(args) && args.targets.length !== 1) return;
    if (!Option.exists(await trustedConnection(ctx, args), ({ account }) => account.name === args.account)) return;
    const current = await exactTargets(ctx, args);
    if (current.length !== args.targets.length || current.some(({ verified }) => verified)) return;
    return await ctx.db.insert("trustRequests", args);
  },
});

export const connectedAccount = internalQuery({
  args: connectionArgs,
  handler: async (ctx, args) => {
    const maybeRow = await trustedConnection(ctx, args);
    if (Option.isNone(maybeRow)) return;
    return { name: maybeRow.value.account.name };
  },
});

export const lock = internalMutation({
  args: { ...requestArgs, leaseId: v.string() },
  handler: async (ctx, args) => {
    const now = Date.now();
    const maybeRow = Option.filter(
      Option.fromNullOr(await ctx.db.get(args.requestId)),
      (row) =>
        row.owner === args.owner &&
        row.connection === args.connection &&
        row.organization === args.organization &&
        isFirstRelease(row) === isFirstRelease(args) &&
        row.expiresAt > now,
    );
    if (Option.isNone(maybeRow)) return;
    const row = maybeRow.value;
    if (isLeased(row, now)) return { locked: false as const, account: row.account, count: row.targets.length };
    await ctx.db.patch(row._id, { lease: { id: args.leaseId, until: now + 75_000 } });
    return { locked: true as const, row };
  },
});

export const save = internalMutation({
  args: { requestId, leaseId: v.string(), secret: trustRequest.secret },
  handler: async (ctx, args) => {
    const maybeRow = Option.filter(Option.fromNullOr(await ctx.db.get(args.requestId)), (row) => holds(row, args.leaseId));
    if (Option.isNone(maybeRow)) return false;
    // Replaced, not patched: saving ends the lease, whose key leaves the row.
    await ctx.db.replace(maybeRow.value._id, { ...Struct.omit(maybeRow.value, ["lease"]), secret: args.secret });
    return true;
  },
});

export const remove = internalMutation({
  args: { requestId, leaseId: v.optional(v.string()) },
  handler: async (ctx, args) => {
    // Without a lease only a request that is over may go: it expired, and nobody is working on it.
    const mayRemove = (row: Doc<"trustRequests">) =>
      Option.match(Option.fromUndefinedOr(args.leaseId), {
        onNone: () => row.expiresAt <= Date.now() && !isLeased(row, Date.now()),
        onSome: (leaseId) => holds(row, leaseId),
      });
    const maybeRow = Option.filter(Option.fromNullOr(await ctx.db.get(args.requestId)), mayRemove);
    if (Option.isNone(maybeRow)) return;
    await ctx.db.delete(maybeRow.value._id);
    return maybeRow.value;
  },
});

export const record = internalMutation({
  args: { requestId, leaseId: v.string(), target: trustTarget },
  handler: async (ctx, { requestId: id, leaseId, target }) => {
    const maybePending = Option.filter(Option.fromNullOr(await ctx.db.get(id)), (row) => holds(row, leaseId) && row.expiresAt > Date.now());
    if (Option.isNone(maybePending)) return false;
    if ((await exactTargets(ctx, { ...maybePending.value, targets: [target] })).length !== 1) return false;
    const maybeExisting = await packageRow(ctx, target.packageName);
    const now = Date.now();
    const isOther = ({ environment }: { readonly environment: string }) => environment !== target.environment;
    const publishers = Option.match(maybeExisting, { onNone: () => [], onSome: (row) => row.trustedPublishers }).filter(isOther);
    const verified = Option.getOrElse(
      Option.flatMap(maybeExisting, (row) => Option.fromUndefinedOr(row.verifiedPublishers)),
      () => [],
    ).filter(isOther);
    const patch = {
      trustedPublishers: [...publishers, { environment: target.environment, registeredAt: now }],
      verifiedPublishers: [...verified, { repository: target.repository, environment: target.environment, registeredAt: now }],
      lastProvisionedAt: now,
    };
    if (Option.isNone(maybeExisting)) await ctx.db.insert("packages", { packageName: target.packageName, codeRepositoryId: target.repositoryId, ...patch });
    else await ctx.db.patch(maybeExisting.value._id, patch);
    return true;
  },
});
