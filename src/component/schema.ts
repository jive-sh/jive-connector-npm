import { defineSchema, defineTable } from "convex/server";
import { v } from "convex/values";
import { connectionTables, deviceSignInTable } from "jive-abstract-connector";
import { publisherAttempt } from "./validators";
import { trustRequest, verifiedPublisher } from "./trustState";

// The component's own tables; an installing app cannot read them except through the component's functions.
export default defineSchema({
  ...connectionTables,
  deviceSignIns: deviceSignInTable,
  trustRequests: defineTable(trustRequest).index("by_organization", ["organization"]).index("by_organization_and_expires_at", ["organization", "expiresAt"]),

  /**
   * Each package `packages.setup` (or `trustSetup`) provisioned. It is bound to the code repository that first
   * provisioned it (`codeRepositoryId`, the installing app's id). `trustedPublishers` records when Jive registered each
   * environment's publisher, because npm doesn't say whether an unvalidated publisher is still waiting for its first
   * publish or expired. The rows and their shape are the ones this connector stored under its earlier package name.
   */
  packages: defineTable({
    packageName: v.string(),
    codeRepositoryId: v.string(),
    trustedPublishers: v.array(v.object({ environment: v.string(), registeredAt: v.number() })),
    verifiedPublishers: v.optional(v.array(verifiedPublisher)),
    lastProvisionedAt: v.number(),
  })
    .index("by_package_name", ["packageName"])
    .index("by_code_repository", ["codeRepositoryId"]),

  /**
   * At most one provisioning of a package at a time: taken in a mutation, so Convex's serializable transactions let
   * one caller win, before the action calls npm. An action that dies never releases its claim, so a claim past
   * `expiresAt` may be taken over.
   */
  provisioningClaims: defineTable({
    packageName: v.string(),
    holder: v.string(),
    expiresAt: v.number(),
  }).index("by_package_name", ["packageName"]),

  /** The repository owns an unfinished provisioning even if its short-lived worker claim expires. */
  packageReservations: defineTable({
    packageName: v.string(),
    codeRepositoryId: v.string(),
    publisherAttempts: v.array(publisherAttempt),
  }).index("by_package_name", ["packageName"]),

  /**
   * Which credential the organization's passkey is on npm. `signerHandle` and `verifiedConnections` are only in rows
   * 0.4.0 wrote, and nothing reads them: the handle's function is gone, and a verification was the person's word, not
   * npm's. jive-abstract-connector keeps the signer (`passkeySigners`) and each proven step (`completedSetupSteps`).
   */
  passkeyReferences: defineTable({
    organization: v.string(),
    passkeyId: v.optional(v.string()),
    signerHandle: v.optional(v.string()),
    verifiedConnections: v.optional(
      v.array(
        v.object({
          connection: v.string(),
          passkeyId: v.string(),
          verifiedAt: v.number(),
        }),
      ),
    ),
  }).index("by_organization", ["organization"]),

  /** npm's page and poll URL for a write waiting on the organization's passkey. One per package. */
  passkeyApprovals: defineTable({
    packageName: v.string(),
    pageUrl: v.string(),
    pollUrl: v.string(),
    reason: v.string(),
    rpId: v.string(),
    passkeyId: v.optional(v.string()),
    /** Which write the next call retries with the one-time result: changing access, provisioning the package, or removing it. */
    write: v.union(v.literal("access"), v.literal("provision"), v.literal("remove")),
  }).index("by_package_name", ["packageName"]),
});
