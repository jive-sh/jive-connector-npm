import { v } from "convex/values";
import { internalQuery, mutation } from "./_generated/server";

/**
 * The passkey reference the installing app gives this connector. The component stores the reference only. It asks
 * the installing deployment to sign (`/org-passkey/npm`) and never sees the private key.
 */

export const note = mutation({
  args: { organization: v.string(), passkeyId: v.string() },
  returns: v.null(),
  handler: async (ctx, { organization, passkeyId }) => {
    if (passkeyId.length === 0 || passkeyId.length > 200) return null;
    const existing = await ctx.db.query("passkeyReferences").withIndex("by_organization", (q) => q.eq("organization", organization)).unique();
    if (existing === null) await ctx.db.insert("passkeyReferences", { organization, passkeyId });
    else if (existing.passkeyId !== passkeyId) await ctx.db.patch(existing._id, { passkeyId });
    return null;
  },
});

export const forOrganization = internalQuery({
  args: { organization: v.string() },
  returns: v.union(v.null(), v.string()),
  handler: async (ctx, { organization }) => {
    const row = await ctx.db.query("passkeyReferences").withIndex("by_organization", (q) => q.eq("organization", organization)).unique();
    return row?.passkeyId ?? null;
  },
});
