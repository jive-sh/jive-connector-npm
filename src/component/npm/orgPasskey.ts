import { Effect, Option } from "effect";
import { recordSetupStep, signWithOrganizationPasskey } from "jive-abstract-connector";
import { approveNpmSecurityKey, NPM_RP_ID } from "../../npmSecurityKey";
import { internal } from "../_generated/api";
import type { ActionCtx } from "../_generated/server";
import { npmRegistryUrl } from "./registryUrl";

/**
 * Answers npm's security-key page with the organization's passkey. The organization's server signs, for npm's site
 * only; the private key never leaves it. A missing signer, a missing passkey or a Cloudflare challenge leaves the write
 * waiting.
 */

export type PasskeyActionCtx = Pick<ActionCtx, "runQuery" | "runMutation" | "runAction">;

/** npm's setup step in an account's status: the organization's passkey is a security key of the npm account. */
export const PASSKEY_STEP = "passkey";

export interface SubmitOrgPasskeyInput {
  readonly organization: string;
  readonly pageUrl: string;
  /** The credential the connection names, when it names one. */
  readonly maybeCredentialId: Option.Option<string>;
}

export type SubmitOrgPasskeyResult = { readonly submitted: true; readonly credentialId: string } | { readonly submitted: false; readonly reason: string };

const isLoopbackHost = (hostname: string): boolean => hostname === "127.0.0.1" || hostname === "localhost" || hostname === "::1";

/**
 * Keeps live deployments strictly on `https://www.npmjs.com` (never loopback) and keeps loopback test registries
 * strictly on loopback security-key pages (never hitting live `www.npmjs.com`).
 */
const pageMatchesRegistry = (pageUrl: string, registryUrl: string): boolean => {
  if (!URL.canParse(pageUrl) || !URL.canParse(registryUrl)) return false;
  const page = new URL(pageUrl);
  const registry = new URL(registryUrl);
  if (page.username !== "" || page.password !== "" || page.hash !== "") return false;
  if (isLoopbackHost(registry.hostname)) {
    return page.protocol === "http:" && (page.hostname === "127.0.0.1" || page.hostname === "localhost");
  }
  return page.protocol === "https:" && page.hostname === NPM_RP_ID;
};

const toArrayBuffer = (bytes: Uint8Array): ArrayBuffer => {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
};

/** Signs npm's security-key ceremony with the organization's passkey and submits the assertion to npm's page. */
export const submitOrgPasskey = async (ctx: PasskeyActionCtx, input: SubmitOrgPasskeyInput): Promise<SubmitOrgPasskeyResult> => {
  const { organization, pageUrl } = input;
  if (!pageMatchesRegistry(pageUrl, npmRegistryUrl())) {
    return { submitted: false, reason: "npm's security-key page does not match the configured registry" };
  }
  const maybeKnown = Option.fromNullishOr(await ctx.runQuery(internal.passkeyReference.forOrganization, { organization }));
  const maybeCredentialId = Option.orElse(input.maybeCredentialId, () => maybeKnown);

  let maybeSigned = Option.none<string>();
  const result = await approveNpmSecurityKey({
    pageUrl,
    fetch,
    sign: async (signedBytes) => {
      const { credentialId, signature } = await Effect.runPromise(
        signWithOrganizationPasskey(ctx, {
          organization,
          rpId: NPM_RP_ID,
          maybeCredentialId,
          signedBytes: toArrayBuffer(signedBytes),
        }),
      );
      maybeSigned = Option.some(credentialId);
      return { credentialId, signature: new Uint8Array(signature) };
    },
  });
  if (result.status !== "submitted") return { submitted: false, reason: result.reason };
  if (Option.isNone(maybeSigned)) return { submitted: false, reason: "the organization's passkey could not answer npm" };

  return { submitted: true, credentialId: maybeSigned.value };
};

/**
 * Keeps what npm's approval of a page the passkey answered proves: which credential npm knows, and that the account's
 * setup step is done. Call it only once npm's result endpoint says approved, since npm answers a submitted form first.
 */
export const passkeyAccepted = async (
  ctx: PasskeyActionCtx,
  input: {
    readonly organization: string;
    readonly connection: string;
    readonly credentialId: string;
  },
): Promise<void> => {
  const { organization, connection, credentialId } = input;
  await ctx.runMutation(internal.passkeyReference.noteAccepted, { organization, passkeyId: credentialId });
  await Effect.runPromise(recordSetupStep(ctx, { connection, organization, step: PASSKEY_STEP }));
};
