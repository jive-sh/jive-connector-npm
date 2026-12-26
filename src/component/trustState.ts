import { v, type Infer } from "convex/values";

export const trustTarget = v.object({
  packageName: v.string(),
  repositoryId: v.string(),
  repository: v.object({ owner: v.string(), name: v.string() }),
  environment: v.string(),
});
export type TrustTarget = Infer<typeof trustTarget>;

export const trustSetupArgs = { organization: v.string(), owner: v.string(), connection: v.string(), firstRelease: v.optional(v.literal(true)) };
export const sealedState = v.object({ keyVersion: v.number(), sealed: v.string() });
export const trustRequest = {
  ...trustSetupArgs,
  targets: v.array(trustTarget),
  account: v.string(),
  expiresAt: v.number(),
  lease: v.optional(v.object({ id: v.string(), until: v.number() })),
  secret: sealedState,
};

export const verifiedPublisher = v.object({
  repository: v.object({ owner: v.string(), name: v.string() }),
  environment: v.string(),
  registeredAt: v.number(),
});

export const trustSetupReply = v.union(
  v.object({
    status: v.literal("waiting"),
    requestId: v.string(),
    url: v.string(),
    count: v.number(),
    account: v.string(),
    pollAfterMs: v.number(),
    /** Set when the wait is npm's security key (for example when no org signer handle is configured or npm returns a challenge). */
    rpId: v.optional(v.string()),
    passkeyId: v.optional(v.string()),
  }),
  v.object({ status: v.literal("working"), requestId: v.string(), count: v.number(), account: v.string(), pollAfterMs: v.number() }),
  v.object({ status: v.literal("done") }),
  v.object({ status: v.literal("refused"), reason: v.string() }),
);
export type TrustSetupReply = Infer<typeof trustSetupReply>;
