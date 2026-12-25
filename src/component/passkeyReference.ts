import { v } from "convex/values";
import {
  isPasskeySignerHandle,
  NPM_RP_ID,
  npmPasskeySetupInstructions,
  npmTfaSetupUrl,
} from "../npmSecurityKey";
import type { Doc } from "./_generated/dataModel";
import { internalMutation, internalQuery, mutation, query, type MutationCtx, type QueryCtx } from "./_generated/server";

/**
 * The organization's npm passkey reference, internal Convex signer handle (`keys:signPasskeyInternal`), and
 * per-connection verification state. The component never sees the private key and never makes an HTTP loopback call.
 */

const isValidOrganization = (organization: string): boolean =>
  organization.trim().length > 0 && organization.length <= 200 && !/[\r\n]/.test(organization);

const isValidPasskeyId = (passkeyId: string): boolean =>
  passkeyId.length > 0 && passkeyId.length <= 200 && !/[\s\r\n]/.test(passkeyId);

const refByOrganization = (ctx: QueryCtx | MutationCtx, organization: string) =>
  ctx.db.query("passkeyReferences").withIndex("by_organization", (q) => q.eq("organization", organization)).unique();

async function npmConnectionOf(ctx: QueryCtx | MutationCtx, organization: string, connection: string): Promise<Doc<"connections"> | null> {
  const id = ctx.db.normalizeId("connections", connection);
  if (id === null) return null;
  const row = await ctx.db.get(id);
  return row !== null && row.organization === organization && row.system === "npm" && !row.shared ? row : null;
}

const connectionSetupFields = {
  connection: v.string(),
  account: v.string(),
  rpId: v.string(),
  tfaSetupUrl: v.union(v.string(), v.null()),
  instructions: v.string(),
  signerConfigured: v.boolean(),
  passkeyId: v.union(v.string(), v.null()),
  verified: v.boolean(),
  verifiedAt: v.union(v.number(), v.null()),
};

function setupStatusOf(organization: string, connectionRow: Doc<"connections">, ref: Doc<"passkeyReferences"> | null) {
  const verifiedEntry = ref?.verifiedConnections?.find((entry) => entry.connection === connectionRow._id);
  const signerConfigured = ref?.signerHandle !== undefined && isPasskeySignerHandle(ref.signerHandle);
  const passkeyId = verifiedEntry?.passkeyId ?? ref?.passkeyId ?? null;
  return {
    connection: connectionRow._id,
    account: connectionRow.account.name,
    rpId: NPM_RP_ID,
    tfaSetupUrl: npmTfaSetupUrl(connectionRow.account.name),
    instructions: npmPasskeySetupInstructions(organization),
    signerConfigured,
    passkeyId,
    verified: verifiedEntry !== undefined,
    verifiedAt: verifiedEntry?.verifiedAt ?? null,
  };
}

function upsertVerifiedConnection(
  existing: ReadonlyArray<{ readonly connection: string; readonly passkeyId: string; readonly verifiedAt: number }> | undefined,
  entry: { readonly connection: string; readonly passkeyId: string; readonly verifiedAt: number },
) {
  return [...(existing ?? []).filter((item) => item.connection !== entry.connection), entry];
}

/** Notes the organization's npm passkey credentialId, preserving any configured signer handle and verified connections. */
export const note = mutation({
  args: { organization: v.string(), passkeyId: v.string() },
  returns: v.null(),
  handler: async (ctx, { organization, passkeyId }) => {
    if (!isValidOrganization(organization) || !isValidPasskeyId(passkeyId)) return null;
    const existing = await refByOrganization(ctx, organization);
    if (existing === null) await ctx.db.insert("passkeyReferences", { organization, passkeyId });
    else if (existing.passkeyId !== passkeyId) await ctx.db.patch(existing._id, { passkeyId });
    return null;
  },
});

/**
 * Registers or clears the installing organization server's internal passkey signer handle (`keys:signPasskeyInternal`,
 * produced with `createFunctionHandle`). Optionally records the organization's `passkeyId` in the same call.
 */
export const configureSigner = mutation({
  args: {
    organization: v.string(),
    signerHandle: v.union(v.string(), v.null()),
    passkeyId: v.optional(v.string()),
  },
  returns: v.null(),
  handler: async (ctx, { organization, signerHandle, passkeyId }) => {
    if (!isValidOrganization(organization)) throw new Error("Invalid organization identifier.");
    if (signerHandle !== null && !isPasskeySignerHandle(signerHandle)) {
      throw new Error("passkeySignerHandle must be a Convex function handle (function://...).");
    }
    if (passkeyId !== undefined && !isValidPasskeyId(passkeyId)) {
      throw new Error("Invalid passkeyId.");
    }
    const existing = await refByOrganization(ctx, organization);
    if (existing === null) {
      if (signerHandle === null && passkeyId === undefined) return null;
      await ctx.db.insert("passkeyReferences", {
        organization,
        ...(signerHandle === null ? {} : { signerHandle }),
        ...(passkeyId === undefined ? {} : { passkeyId }),
      });
      return null;
    }
    await ctx.db.patch(existing._id, {
      signerHandle: signerHandle ?? undefined,
      ...(passkeyId === undefined ? {} : { passkeyId }),
    });
    return null;
  },
});

/**
 * Records that the organization's passkey (`passkeyId` / `credentialId`) has been registered/verified on `connection`.
 * Also updates the organization's stored `passkeyId` while preserving any configured `signerHandle`.
 */
export const markVerified = mutation({
  args: { organization: v.string(), connection: v.string(), passkeyId: v.string() },
  returns: v.union(
    v.object({
      status: v.literal("verified"),
      connection: v.string(),
      account: v.string(),
      passkeyId: v.string(),
      verifiedAt: v.number(),
    }),
    v.object({ status: v.literal("refused"), reason: v.string() }),
  ),
  handler: async (ctx, { organization, connection, passkeyId }) => {
    if (!isValidOrganization(organization)) return { status: "refused" as const, reason: "Invalid organization identifier." };
    if (!isValidPasskeyId(passkeyId)) return { status: "refused" as const, reason: "Invalid passkey credential ID." };
    const conn = await npmConnectionOf(ctx, organization, connection);
    if (conn === null) return { status: "refused" as const, reason: "The npm connection does not exist for this organization." };
    const verifiedAt = Date.now();
    const existing = await refByOrganization(ctx, organization);
    const verifiedConnections = upsertVerifiedConnection(existing?.verifiedConnections, {
      connection: conn._id,
      passkeyId,
      verifiedAt,
    });
    if (existing === null) {
      await ctx.db.insert("passkeyReferences", { organization, passkeyId, verifiedConnections });
    } else {
      await ctx.db.patch(existing._id, { passkeyId, verifiedConnections });
    }
    return { status: "verified" as const, connection: conn._id, account: conn.account.name, passkeyId, verifiedAt };
  },
});

/**
 * v1 connect-flow passkey setup metadata for one connected npm account: validated npm TFA deep link, instructions,
 * whether an internal signer handle is wired, and whether the passkey has been verified on this connection.
 */
export const setupStatus = query({
  args: { organization: v.string(), connection: v.string() },
  returns: v.union(
    v.object({ status: v.literal("missing") }),
    v.object({ status: v.literal("ready"), ...connectionSetupFields }),
  ),
  handler: async (ctx, { organization, connection }) => {
    if (!isValidOrganization(organization)) return { status: "missing" as const };
    const conn = await npmConnectionOf(ctx, organization, connection);
    if (conn === null) return { status: "missing" as const };
    const ref = await refByOrganization(ctx, organization);
    return { status: "ready" as const, ...setupStatusOf(organization, conn, ref) };
  },
});

/** v1 connect-flow passkey setup metadata for every connected npm account of an organization. */
export const setupStatuses = query({
  args: { organization: v.string() },
  returns: v.array(v.object(connectionSetupFields)),
  handler: async (ctx, { organization }) => {
    if (!isValidOrganization(organization)) return [];
    const [connections, ref] = await Promise.all([
      ctx.db
        .query("connections")
        .withIndex("by_organization_and_system", (q) => q.eq("organization", organization).eq("system", "npm"))
        .collect(),
      refByOrganization(ctx, organization),
    ]);
    return connections
      .filter((row) => !row.shared)
      .map((conn) => setupStatusOf(organization, conn, ref));
  },
});

export const forOrganization = internalQuery({
  args: { organization: v.string() },
  returns: v.union(v.null(), v.string()),
  handler: async (ctx, { organization }) => {
    const row = await refByOrganization(ctx, organization);
    return row?.passkeyId ?? null;
  },
});

export const signerForOrganization = internalQuery({
  args: { organization: v.string(), connection: v.optional(v.string()) },
  returns: v.union(
    v.null(),
    v.object({ signerHandle: v.string(), passkeyId: v.optional(v.string()) }),
  ),
  handler: async (ctx, { organization, connection }) => {
    const row = await refByOrganization(ctx, organization);
    if (row === null || row.signerHandle === undefined || !isPasskeySignerHandle(row.signerHandle)) return null;
    const passkeyId =
      (connection === undefined ? undefined : row.verifiedConnections?.find((entry) => entry.connection === connection)?.passkeyId) ??
      row.passkeyId;
    return {
      signerHandle: row.signerHandle,
      ...(passkeyId === undefined ? {} : { passkeyId }),
    };
  },
});

export const recordSuccessfulSign = internalMutation({
  args: { organization: v.string(), passkeyId: v.string(), connection: v.optional(v.string()) },
  returns: v.null(),
  handler: async (ctx, { organization, passkeyId, connection }) => {
    if (!isValidOrganization(organization) || !isValidPasskeyId(passkeyId)) return null;
    const conn = connection === undefined ? null : await npmConnectionOf(ctx, organization, connection);
    const existing = await refByOrganization(ctx, organization);
    const verifiedConnections =
      conn === null
        ? existing?.verifiedConnections
        : upsertVerifiedConnection(existing?.verifiedConnections, {
            connection: conn._id,
            passkeyId,
            verifiedAt: Date.now(),
          });
    if (existing === null) {
      await ctx.db.insert("passkeyReferences", {
        organization,
        passkeyId,
        ...(verifiedConnections === undefined ? {} : { verifiedConnections }),
      });
    } else {
      await ctx.db.patch(existing._id, {
        passkeyId,
        ...(verifiedConnections === undefined ? {} : { verifiedConnections }),
      });
    }
    return null;
  },
});
