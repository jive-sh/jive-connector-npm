import { v } from "convex/values";
import { Option } from "effect";
import { internalMutation, internalQuery, mutation, type MutationCtx, type QueryCtx } from "./_generated/server";

/**
 * Which credential the organization's passkey is on npm: the reference an approval names. The key itself, the signer
 * and whether an account's setup is done are kept by jive-abstract-connector and the organization's server.
 */

const isValidOrganization = (organization: string): boolean => organization.trim().length > 0 && organization.length <= 200 && !/[\r\n]/.test(organization);

const isValidPasskeyId = (passkeyId: string): boolean => passkeyId.length > 0 && passkeyId.length <= 200 && !/[\s\r\n]/.test(passkeyId);

const referenceOf = async (ctx: QueryCtx | MutationCtx, organization: string) =>
  Option.fromNullOr(
    await ctx.db
      .query("passkeyReferences")
      .withIndex("by_organization", (q) => q.eq("organization", organization))
      .unique(),
  );

async function keep(ctx: MutationCtx, { organization, passkeyId }: { readonly organization: string; readonly passkeyId: string }): Promise<void> {
  if (!isValidOrganization(organization) || !isValidPasskeyId(passkeyId)) return;
  const maybeExisting = await referenceOf(ctx, organization);
  if (Option.isNone(maybeExisting)) await ctx.db.insert("passkeyReferences", { organization, passkeyId });
  // A replacement drops what 0.4.0 kept beside it: a signer handle that no longer works, and unproven verifications.
  else if (!Option.contains(Option.fromUndefinedOr(maybeExisting.value.passkeyId), passkeyId))
    await ctx.db.replace(maybeExisting.value._id, { organization, passkeyId });
}

const referenceArgs = { organization: v.string(), passkeyId: v.string() };

/** Notes the organization's npm passkey credentialId, as the installing app knows it. */
export const note = mutation({ args: referenceArgs, returns: v.null(), handler: keep });

/** Notes the credential npm itself accepted. */
export const noteAccepted = internalMutation({ args: referenceArgs, returns: v.null(), handler: keep });

export const forOrganization = internalQuery({
  args: { organization: v.string() },
  returns: v.union(v.null(), v.string()),
  handler: async (ctx, { organization }) => {
    const maybePasskeyId = Option.flatMap(await referenceOf(ctx, organization), (row) => Option.fromUndefinedOr(row.passkeyId));
    if (Option.isNone(maybePasskeyId)) return;
    return maybePasskeyId.value;
  },
});
