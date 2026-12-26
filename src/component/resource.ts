import { v } from "convex/values";
import { Option, Struct } from "effect";
import { internalMutation, internalQuery, query, type QueryCtx } from "./_generated/server";
import { sameClaims } from "./claims";
import { publisherAttempt } from "./validators";
import { verifiedPublisher } from "./trustState";

const packageByName = async (ctx: QueryCtx, packageName: string) =>
  Option.fromNullOr(
    await ctx.db
      .query("packages")
      .withIndex("by_package_name", (q) => q.eq("packageName", packageName))
      .unique(),
  );

const reservationByName = async (ctx: QueryCtx, packageName: string) =>
  Option.fromNullOr(
    await ctx.db
      .query("packageReservations")
      .withIndex("by_package_name", (q) => q.eq("packageName", packageName))
      .unique(),
  );

const claimByName = async (ctx: QueryCtx, packageName: string) =>
  Option.fromNullOr(
    await ctx.db
      .query("provisioningClaims")
      .withIndex("by_package_name", (q) => q.eq("packageName", packageName))
      .unique(),
  );

const approvalByName = async (ctx: QueryCtx, packageName: string) =>
  Option.fromNullOr(
    await ctx.db
      .query("passkeyApprovals")
      .withIndex("by_package_name", (q) => q.eq("packageName", packageName))
      .unique(),
  );

const hasActiveClaim = async (ctx: QueryCtx, { packageName, holder }: { packageName: string; holder: string }) =>
  Option.exists(await claimByName(ctx, packageName), (claim) => claim.holder === holder && claim.expiresAt > Date.now());

const reservationArgs = { packageName: v.string(), codeRepositoryId: v.string(), holder: v.string() };
const registeredPublisher = v.object({ environment: v.string(), registeredAt: v.number() });

/**
 * What the component keeps about each package it provisioned: which code repository it is bound to, when each
 * environment's publisher was registered, and the claim that lets one provisioning of a package run at a time. A
 * provisioning against npm runs in `packages.setup` (`system.ts`), which calls these.
 */

/**
 * The packages this component holds for these code repositories: those `packages.setup` (or `trustSetup`) made ready
 * for them, not everything the npm account maintains. Reads only what is recorded here, so it asks npm nothing and
 * takes no account.
 */
export const packagesOfCodeRepositories = query({
  args: { codeRepositoryIds: v.array(v.string()) },
  returns: v.array(v.object({ packageName: v.string(), codeRepositoryId: v.string(), lastProvisionedAt: v.number() })),
  handler: async (ctx, { codeRepositoryIds }) => {
    const packages = await Promise.all(
      [...new Set(codeRepositoryIds)].map((id) =>
        ctx.db
          .query("packages")
          .withIndex("by_code_repository", (q) => q.eq("codeRepositoryId", id))
          .collect(),
      ),
    );
    return packages.flat().map(({ packageName, codeRepositoryId, lastProvisionedAt }) => ({ packageName, codeRepositoryId, lastProvisionedAt }));
  },
});

/** The id the component knows a package by: what `provision` answered as `instanceId` before. Null for one it has none of. */
export const instanceId = query({
  args: { packageName: v.string() },
  returns: v.union(v.null(), v.string()),
  handler: async (ctx, { packageName }) => {
    const maybeRecord = await packageByName(ctx, packageName);
    if (Option.isNone(maybeRecord)) return;
    return maybeRecord.value._id;
  },
});

export const packageRecord = internalQuery({
  args: { packageName: v.string() },
  returns: v.union(
    v.null(),
    v.object({
      codeRepositoryId: v.string(),
      trustedPublishers: v.array(registeredPublisher),
      verifiedPublishers: v.optional(v.array(verifiedPublisher)),
    }),
  ),
  handler: async (ctx, { packageName }) => {
    const maybeRecord = await packageByName(ctx, packageName);
    if (Option.isNone(maybeRecord)) return;
    return Struct.pick(maybeRecord.value, ["codeRepositoryId", "trustedPublishers", "verifiedPublishers"]);
  },
});

/** Includes a pending reservation when no ready row exists. Issuance still reads only ready rows. */
export const packageOwner = internalQuery({
  args: { packageName: v.string() },
  returns: v.union(v.null(), v.string()),
  handler: async (ctx, { packageName }) => {
    const [maybeReady, maybePending] = [await packageByName(ctx, packageName), await reservationByName(ctx, packageName)];
    if (Option.isSome(maybeReady)) return maybeReady.value.codeRepositoryId;
    if (Option.isNone(maybePending)) return;
    return maybePending.value.codeRepositoryId;
  },
});

/** Takes the package's claim for `holder`; false while another unexpired claim stands. */
export const claim = internalMutation({
  args: { packageName: v.string(), holder: v.string(), expiresInMs: v.number() },
  returns: v.boolean(),
  handler: async (ctx, { packageName, holder, expiresInMs }) => {
    const now = Date.now();
    const maybeExisting = await claimByName(ctx, packageName);
    if (Option.exists(maybeExisting, ({ expiresAt }) => expiresAt > now)) return false;
    if (Option.isSome(maybeExisting)) await ctx.db.delete(maybeExisting.value._id);
    await ctx.db.insert("provisioningClaims", { packageName, holder, expiresAt: now + expiresInMs });
    return true;
  },
});

/** Releases the claim if `holder` still holds it; one taken over after expiring is left to its new holder. */
export const release = internalMutation({
  args: { packageName: v.string(), holder: v.string() },
  returns: v.null(),
  handler: async (ctx, { packageName, holder }) => {
    const maybeExisting = await claimByName(ctx, packageName);
    if (Option.isSome(maybeExisting) && maybeExisting.value.holder === holder) await ctx.db.delete(maybeExisting.value._id);
  },
});

/** Reserves an eligible package for its repository before any registry write. */
export const reservePackage = internalMutation({
  args: reservationArgs,
  returns: v.union(
    v.literal("claimLost"),
    v.literal("boundElsewhere"),
    v.object({
      publisherAttempts: v.array(publisherAttempt),
    }),
  ),
  handler: async (ctx, args) => {
    const { packageName, codeRepositoryId } = args;
    if (!(await hasActiveClaim(ctx, args))) return "claimLost" as const;
    const maybeReady = await packageByName(ctx, packageName);
    const maybePending = await reservationByName(ctx, packageName);
    const isElsewhere = (row: { readonly codeRepositoryId: string }) => row.codeRepositoryId !== codeRepositoryId;
    if (Option.exists(maybeReady, isElsewhere) || Option.exists(maybePending, isElsewhere)) return "boundElsewhere" as const;
    if (Option.isSome(maybePending)) return { publisherAttempts: maybePending.value.publisherAttempts };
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
    const { packageName, codeRepositoryId } = args;
    const maybePending = await reservationByName(ctx, packageName);
    if (Option.isNone(maybePending) || maybePending.value.codeRepositoryId !== codeRepositoryId) return false;
    const pending = maybePending.value;
    const maybePublisher = Option.fromUndefinedOr(args.publisher);
    if (Option.isSome(maybePublisher)) {
      const publisher = maybePublisher.value;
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
    const maybePending = await reservationByName(ctx, packageName);
    if (Option.isNone(maybePending) || maybePending.value.codeRepositoryId !== codeRepositoryId) return false;
    const maybeRecord = await packageByName(ctx, packageName);
    if (Option.exists(maybeRecord, (record) => record.codeRepositoryId !== codeRepositoryId)) return false;
    const earlier = Option.match(maybeRecord, { onNone: () => [], onSome: (record) => record.trustedPublishers });
    const publishers = new Map(earlier.map((one) => [one.environment, one]));
    for (const publisher of registeredPublishers) publishers.set(publisher.environment, publisher);
    const trustedPublishers = [...publishers.values()];
    if (Option.isNone(maybeRecord)) await ctx.db.insert("packages", { packageName, codeRepositoryId, trustedPublishers, lastProvisionedAt: now });
    else await ctx.db.patch(maybeRecord.value._id, { trustedPublishers, lastProvisionedAt: now });
    await ctx.db.delete(maybePending.value._id);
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
    if (!(await hasActiveClaim(ctx, args))) return;
    const maybePackage = await packageByName(ctx, args.packageName);
    const maybeReservation = await reservationByName(ctx, args.packageName);
    const maybeApproval = await approvalByName(ctx, args.packageName);
    if (Option.isSome(maybePackage)) await ctx.db.delete(maybePackage.value._id);
    if (Option.isSome(maybeReservation)) await ctx.db.delete(maybeReservation.value._id);
    if (Option.isSome(maybeApproval)) await ctx.db.delete(maybeApproval.value._id);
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
    const maybeExisting = await approvalByName(ctx, args.packageName);
    if (Option.isNone(maybeExisting)) await ctx.db.insert("passkeyApprovals", args);
    // A passkey id left out keeps the one the row has.
    else await ctx.db.patch(maybeExisting.value._id, args);
  },
});

export const passkeyApprovalFor = internalQuery({
  args: { packageName: v.string() },
  returns: v.union(v.null(), passkeyApprovalRow),
  handler: async (ctx, { packageName }) => {
    const maybeRow = await approvalByName(ctx, packageName);
    if (Option.isNone(maybeRow)) return;
    return Struct.omit(maybeRow.value, ["_id", "_creationTime", "packageName"]);
  },
});

export const forgetPasskeyApproval = internalMutation({
  args: { packageName: v.string() },
  returns: v.null(),
  handler: async (ctx, { packageName }) => {
    const maybeRow = await approvalByName(ctx, packageName);
    if (Option.isSome(maybeRow)) await ctx.db.delete(maybeRow.value._id);
  },
});
