import { v } from "convex/values";
import { internalMutation, internalQuery, query, type MutationCtx, type QueryCtx } from "./_generated/server";
import { sameClaims } from "./claims";
import { publisherAttempt } from "./validators";
import { verifiedPublisher } from "./trustState";

const packageByName = (ctx: QueryCtx | MutationCtx, packageName: string) =>
  ctx.db.query("packages").withIndex("by_package_name", (q) => q.eq("packageName", packageName)).unique();

const reservationByName = (ctx: QueryCtx | MutationCtx, packageName: string) =>
  ctx.db.query("packageReservations").withIndex("by_package_name", (q) => q.eq("packageName", packageName)).unique();

const claimByName = (ctx: MutationCtx, packageName: string) =>
  ctx.db.query("provisioningClaims").withIndex("by_package_name", (q) => q.eq("packageName", packageName)).unique();

async function hasActiveClaim(ctx: MutationCtx, { packageName, holder }: { packageName: string; holder: string }) {
  const claim = await claimByName(ctx, packageName);
  return claim !== null && claim.holder === holder && claim.expiresAt > Date.now();
}

const reservationArgs = { packageName: v.string(), codeRepositoryId: v.string(), holder: v.string() };
const registeredPublisher = v.object({ environment: v.string(), registeredAt: v.number() });

/**
 * What the component keeps about each package it provisioned: which code repository it is bound to, when each
 * environment's publisher was registered, and the claim that lets one provisioning of a package run at a time. A
 * provisioning against npm runs in `packages.create` (`system.ts`), which calls these.
 */

/**
 * The packages this component holds for these code repositories: those `packages.create` made ready for them, not
 * everything the npm account maintains. Reads only what is recorded here, so it asks npm nothing and takes no account.
 */
export const packagesOfCodeRepositories = query({
  args: { codeRepositoryIds: v.array(v.string()) },
  returns: v.array(v.object({ packageName: v.string(), codeRepositoryId: v.string(), lastProvisionedAt: v.number() })),
  handler: async (ctx, { codeRepositoryIds }) => {
    const packages = await Promise.all([...new Set(codeRepositoryIds)].map((id) =>
      ctx.db.query("packages").withIndex("by_code_repository", (q) => q.eq("codeRepositoryId", id)).collect()));
    return packages.flat().map(({ packageName, codeRepositoryId, lastProvisionedAt }) => ({ packageName, codeRepositoryId, lastProvisionedAt }));
  },
});

/** The id the component knows a package by: what `provision` answered as `instanceId` before. Null for one it has none of. */
export const instanceId = query({
  args: { packageName: v.string() },
  returns: v.union(v.null(), v.string()),
  handler: async (ctx, { packageName }) => {
    const record = await ctx.db.query("packages").withIndex("by_package_name", (q) => q.eq("packageName", packageName)).unique();
    return record === null ? null : record._id;
  },
});

export const packageRecord = internalQuery({
  args: { packageName: v.string() },
  returns: v.union(v.null(), v.object({
    codeRepositoryId: v.string(),
    trustedPublishers: v.array(registeredPublisher),
    verifiedPublishers: v.optional(v.array(verifiedPublisher)),
  })),
  handler: async (ctx, { packageName }) => {
    const record = await ctx.db.query("packages").withIndex("by_package_name", (q) => q.eq("packageName", packageName)).unique();
    return record === null ? null : { codeRepositoryId: record.codeRepositoryId, trustedPublishers: record.trustedPublishers,
      ...(record.verifiedPublishers === undefined ? {} : { verifiedPublishers: record.verifiedPublishers }) };
  },
});

/** Includes a pending reservation when no ready row exists. Issuance still reads only ready rows. */
export const packageOwner = internalQuery({
  args: { packageName: v.string() },
  returns: v.union(v.null(), v.string()),
  handler: async (ctx, { packageName }) =>
    (await packageByName(ctx, packageName))?.codeRepositoryId
      ?? (await reservationByName(ctx, packageName))?.codeRepositoryId
      ?? null,
});

/** Takes the package's claim for `holder`; false while another unexpired claim stands. */
export const claim = internalMutation({
  args: { packageName: v.string(), holder: v.string(), expiresInMs: v.number() },
  returns: v.boolean(),
  handler: async (ctx, { packageName, holder, expiresInMs }) => {
    const now = Date.now();
    const existing = await ctx.db.query("provisioningClaims").withIndex("by_package_name", (q) => q.eq("packageName", packageName)).unique();
    if (existing !== null && existing.expiresAt > now) return false;
    if (existing !== null) await ctx.db.delete(existing._id);
    await ctx.db.insert("provisioningClaims", { packageName, holder, expiresAt: now + expiresInMs });
    return true;
  },
});

/** Releases the claim if `holder` still holds it; one taken over after expiring is left to its new holder. */
export const release = internalMutation({
  args: { packageName: v.string(), holder: v.string() },
  returns: v.null(),
  handler: async (ctx, { packageName, holder }) => {
    const existing = await ctx.db.query("provisioningClaims").withIndex("by_package_name", (q) => q.eq("packageName", packageName)).unique();
    if (existing !== null && existing.holder === holder) await ctx.db.delete(existing._id);
    return null;
  },
});

/** Reserves an eligible package for its repository before any registry write. */
export const reservePackage = internalMutation({
  args: reservationArgs,
  returns: v.union(v.literal("claimLost"), v.literal("boundElsewhere"), v.object({
    publisherAttempts: v.array(publisherAttempt),
  })),
  handler: async (ctx, args) => {
    const { packageName, codeRepositoryId } = args;
    if (!(await hasActiveClaim(ctx, args))) return "claimLost" as const;
    const ready = await packageByName(ctx, packageName);
    const pending = await reservationByName(ctx, packageName);
    if ((ready !== null && ready.codeRepositoryId !== codeRepositoryId)
      || (pending !== null && pending.codeRepositoryId !== codeRepositoryId)) return "boundElsewhere" as const;
    if (pending !== null) return { publisherAttempts: pending.publisherAttempts };
    await ctx.db.insert("packageReservations", { packageName, codeRepositoryId, publisherAttempts: [] });
    return { publisherAttempts: [] };
  },
});

/** Authorizes a write under the current claim and records an add attempt before npm might accept it. */
export const prepareWrite = internalMutation({
  args: { ...reservationArgs, publisher: v.optional(publisherAttempt) },
  returns: v.boolean(),
  handler: async (ctx, args) => {
    if (!(await hasActiveClaim(ctx, args))) return false;
    const { packageName, codeRepositoryId, publisher } = args;
    const pending = await reservationByName(ctx, packageName);
    if (pending === null || pending.codeRepositoryId !== codeRepositoryId) return false;
    if (publisher !== undefined) {
      const previous = pending.publisherAttempts.filter((entry) => !sameClaims(entry.claims, publisher.claims));
      await ctx.db.patch(pending._id, { publisherAttempts: [...previous, publisher] });
    }
    return true;
  },
});

/** Promotes the reservation to a ready row while the same worker still holds its claim. */
export const recordProvisioned = internalMutation({
  args: { ...reservationArgs, registeredPublishers: v.array(registeredPublisher), now: v.number() },
  returns: v.boolean(),
  handler: async (ctx, args) => {
    const { packageName, codeRepositoryId, registeredPublishers, now } = args;
    if (!(await hasActiveClaim(ctx, args))) return false;
    const pending = await reservationByName(ctx, packageName);
    if (pending === null || pending.codeRepositoryId !== codeRepositoryId) return false;
    const record = await packageByName(ctx, packageName);
    if (record !== null && record.codeRepositoryId !== codeRepositoryId) return false;
    const publishers = new Map((record?.trustedPublishers ?? []).map((one) => [one.environment, one]));
    for (const publisher of registeredPublishers) publishers.set(publisher.environment, publisher);
    const trustedPublishers = [...publishers.values()];
    if (record === null) await ctx.db.insert("packages", { packageName, codeRepositoryId, trustedPublishers, lastProvisionedAt: now });
    else await ctx.db.patch(record._id, { trustedPublishers, lastProvisionedAt: now });
    await ctx.db.delete(pending._id);
    return true;
  },
});

/**
 * Forgets a package npm no longer has while its removal still holds the package's claim: its binding to a repository,
 * a reservation, and any approval waiting on npm's page. If the claim was lost meanwhile, the next removal forgets them.
 */
export const forgetPackage = internalMutation({
  args: { packageName: v.string(), holder: v.string() },
  returns: v.null(),
  handler: async (ctx, args) => {
    if (!(await hasActiveClaim(ctx, args))) return null;
    const approval = await ctx.db.query("passkeyApprovals").withIndex("by_package_name", (q) => q.eq("packageName", args.packageName)).unique();
    for (const row of [await packageByName(ctx, args.packageName), await reservationByName(ctx, args.packageName), approval]) {
      if (row !== null) await ctx.db.delete(row._id);
    }
    return null;
  },
});

const passkeyApprovalRow = v.object({
  pageUrl: v.string(),
  pollUrl: v.string(),
  reason: v.string(),
  rpId: v.string(),
  passkeyId: v.optional(v.string()),
  write: v.union(v.literal("access"), v.literal("provision"), v.literal("remove")),
});

/** Remembers npm's page for a write the organization's passkey still has to approve. */
export const rememberPasskeyApproval = internalMutation({
  args: { packageName: v.string(), ...passkeyApprovalRow.fields },
  returns: v.null(),
  handler: async (ctx, args) => {
    const row = {
      packageName: args.packageName,
      pageUrl: args.pageUrl,
      pollUrl: args.pollUrl,
      reason: args.reason,
      rpId: args.rpId,
      write: args.write,
      ...(args.passkeyId === undefined ? {} : { passkeyId: args.passkeyId }),
    };
    const existing = await ctx.db.query("passkeyApprovals").withIndex("by_package_name", (q) => q.eq("packageName", args.packageName)).unique();
    if (existing === null) await ctx.db.insert("passkeyApprovals", row);
    else await ctx.db.patch(existing._id, row);
    return null;
  },
});

export const passkeyApprovalFor = internalQuery({
  args: { packageName: v.string() },
  returns: v.union(v.null(), passkeyApprovalRow),
  handler: async (ctx, { packageName }) => {
    const row = await ctx.db.query("passkeyApprovals").withIndex("by_package_name", (q) => q.eq("packageName", packageName)).unique();
    if (row === null) return null;
    return {
      pageUrl: row.pageUrl,
      pollUrl: row.pollUrl,
      reason: row.reason,
      rpId: row.rpId,
      write: row.write,
      ...(row.passkeyId === undefined ? {} : { passkeyId: row.passkeyId }),
    };
  },
});

export const forgetPasskeyApproval = internalMutation({
  args: { packageName: v.string() },
  returns: v.null(),
  handler: async (ctx, { packageName }) => {
    const row = await ctx.db.query("passkeyApprovals").withIndex("by_package_name", (q) => q.eq("packageName", packageName)).unique();
    if (row !== null) await ctx.db.delete(row._id);
    return null;
  },
});
