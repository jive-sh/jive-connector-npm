import { v, type Infer } from "convex/values";

/** The account an operation acts as: a token from that person's own npm login. No second factor is held. */
export const account = v.object({ token: v.string() });
export type Account = Infer<typeof account>;

export const trustedPublisherClaims = v.object({
  provider: v.literal("github"),
  repository: v.object({ owner: v.string(), name: v.string() }),
  workflowFile: v.string(),
  environment: v.optional(v.string()),
});
export type TrustedPublisherClaims = Infer<typeof trustedPublisherClaims>;

export const publisherAttempt = v.object({ claims: trustedPublisherClaims, startedAt: v.number() });
export type PublisherAttempt = Infer<typeof publisherAttempt>;

export const trustedPublisherStatus = v.union(v.literal("validated"), v.literal("unvalidated"));

export const trustedPublisher = v.object({ id: v.string(), claims: trustedPublisherClaims, status: trustedPublisherStatus });
export type TrustedPublisher = Infer<typeof trustedPublisher>;
