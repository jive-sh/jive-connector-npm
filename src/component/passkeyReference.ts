import { v } from "convex/values";
import { internalMutation, internalQuery, mutation, type MutationCtx, type QueryCtx } from "./_generated/server";

/**
 * Which credential the organization's passkey is on npm: the reference an approval names. The key itself, the signer
 * and whether an account's setup is done are kept by jive-abstract-connector and the organization's server.
 */

const isValidOrganization = (organization: string): boolean =>
  organization.trim().length > 0 && organization.length <= 200 && !/[\r\n]/.test(organization);

const isValidPasskeyId = (passkeyId: string): boolean =>
  passkeyId.length > 0 && passkeyId.length <= 200 && !/[\s\r\n]/.test(passkeyId);

const refByOrganization = (ctx: QueryCtx | MutationCtx, organization: string) =>
  ctx.db.query("passkeyReferences").withIndex("by_organization", (q) => q.eq("organization", organization)).unique();

async function keep(ctx: MutationCtx, { organization, passkeyId }: { readonly organization: string; readonly passkeyId: string }): Promise<null> {
  if (!isValidOrganization(organization) || !isValidPasskeyId(passkeyId)) return null;
  const existing = await refByOrganization(ctx, organization);
  if (existing === null) await ctx.db.insert("passkeyReferences", { organization, passkeyId });
  // A replacement drops what 0.4.0 kept beside it: a signer handle that no longer works, and unproven verifications.
  else if (existing.passkeyId !== passkeyId) await ctx.db.replace(existing._id, { organization, passkeyId });
  return null;
}

const referenceArgs = { organization: v.string(), passkeyId: v.string() };

/** Notes the organization's npm passkey credentialId, as the installing app knows it. */
export const note = mutation({ args: referenceArgs, returns: v.null(), handler: keep });

/** Notes the credential npm itself accepted. */
export const noteAccepted = internalMutation({ args: referenceArgs, returns: v.null(), handler: keep });

export const forOrganization = internalQuery({
  args: { organization: v.string() },
  returns: v.union(v.null(), v.string()),
  handler: async (ctx, { organization }) => (await refByOrganization(ctx, organization))?.passkeyId ?? null,
});
