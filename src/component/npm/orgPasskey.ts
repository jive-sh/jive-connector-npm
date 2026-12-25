import {
  approveNpmSecurityKey,
  isPasskeySignerHandle,
  NPM_RP_ID,
  type OrgPasskeySignerHandle,
  type OrgPasskeySignResult,
} from "../../npmSecurityKey";
import { internal } from "../_generated/api";
import { env, type ActionCtx } from "../_generated/server";

/**
 * Asks the installing organization server to sign with the organization's npm passkey via its internal Convex
 * function handle (`keys:signPasskeyInternal`), then posts npm's security-key form.
 *
 * The private key stays sealed on the organization server — zero HTTP loopback and zero `CONNECTION_KEY` sealing
 * over HTTP. A missing signer handle, missing passkey, or Cloudflare challenge leaves the write waiting.
 */

export type PasskeyActionCtx = Pick<ActionCtx, "runQuery" | "runMutation" | "runAction">;

export interface SubmitOrgPasskeyOptions {
  /** Optional explicit Convex function handle to `keys:signPasskeyInternal` (overrides the stored org signer). */
  readonly signerHandle?: string;
  /** Optional expected WebAuthn credentialId to require when signing. */
  readonly credentialId?: string;
  /** Optional npm connection ID; when provided and npm accepts the assertion, marks this connection verified. */
  readonly connection?: string;
  /** Optional fetch override for unit tests. */
  readonly fetch?: typeof fetch;
}

export type SubmitOrgPasskeyResult =
  | { readonly submitted: true; readonly credentialId: string }
  | { readonly submitted: false; readonly reason: string };

const isLoopbackHost = (hostname: string): boolean =>
  hostname === "127.0.0.1" || hostname === "localhost" || hostname === "::1";

/**
 * Keeps live deployments strictly on `https://www.npmjs.com` (never loopback) and keeps loopback test registries
 * strictly on loopback security-key pages (never hitting live `www.npmjs.com`).
 */
const pageMatchesRegistry = (pageUrl: string, registryUrl: string | undefined): boolean => {
  let page: URL;
  let registry: URL;
  try {
    page = new URL(pageUrl);
    registry = new URL(registryUrl ?? "https://registry.npmjs.org");
  } catch {
    return false;
  }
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

const extractSignature = (value: unknown): Uint8Array | undefined => {
  if (value instanceof ArrayBuffer) return new Uint8Array(value);
  if (ArrayBuffer.isView(value)) return new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
  return undefined;
};

/**
 * Signs npm's security-key ceremony via the org server's internal `keys:signPasskeyInternal` function handle and
 * submits the WebAuthn assertion to npm's page.
 */
export const submitOrgPasskey = async (
  ctx: PasskeyActionCtx,
  organizationId: string,
  pageUrl: string,
  options?: SubmitOrgPasskeyOptions,
): Promise<SubmitOrgPasskeyResult> => {
  if (organizationId.length === 0 || organizationId.length > 200) {
    return { submitted: false, reason: "invalid organization" };
  }
  if (!pageMatchesRegistry(pageUrl, env.NPM_REGISTRY_URL)) {
    return { submitted: false, reason: "npm's security-key page does not match the configured registry" };
  }

  let signerHandle: OrgPasskeySignerHandle;
  let credentialId: string | undefined;
  if (options?.signerHandle !== undefined) {
    if (!isPasskeySignerHandle(options.signerHandle)) {
      return { submitted: false, reason: "invalid passkey signer handle" };
    }
    signerHandle = options.signerHandle;
    credentialId = options.credentialId;
  } else {
    const stored = await ctx.runQuery(internal.passkeyReference.signerForOrganization, {
      organization: organizationId,
      ...(options?.connection === undefined ? {} : { connection: options.connection }),
    });
    if (stored === null || !isPasskeySignerHandle(stored.signerHandle)) {
      return { submitted: false, reason: "no passkey signer is configured for this organization" };
    }
    signerHandle = stored.signerHandle;
    credentialId = options?.credentialId ?? stored.passkeyId;
  }

  let signedCredentialId: string | undefined;
  const result = await approveNpmSecurityKey({
    pageUrl,
    ...(options?.fetch === undefined ? {} : { fetch: options.fetch }),
    sign: async (signedBytes) => {
      const signed = (await ctx.runAction(signerHandle, {
        rpId: NPM_RP_ID,
        ...(credentialId === undefined ? {} : { credentialId }),
        signedBytes: toArrayBuffer(signedBytes),
      })) as Partial<OrgPasskeySignResult> | null | undefined;
      if (signed === null || signed === undefined || typeof signed !== "object") throw new Error("refused");
      if (typeof signed.credentialId !== "string" || signed.credentialId.length === 0 || signed.credentialId.length > 200) {
        throw new Error("refused");
      }
      const signature = extractSignature(signed.signature);
      if (signature === undefined || signature.byteLength === 0 || signature.byteLength > 512) {
        throw new Error("refused");
      }
      signedCredentialId = signed.credentialId;
      return { credentialId: signed.credentialId, signature };
    },
  });

  if (result.status !== "submitted" || signedCredentialId === undefined) {
    return {
      submitted: false,
      reason: result.status === "unavailable" ? result.reason : "the organization's passkey could not answer npm",
    };
  }

  await ctx.runMutation(internal.passkeyReference.recordSuccessfulSign, {
    organization: organizationId,
    passkeyId: signedCredentialId,
    ...(options?.connection === undefined ? {} : { connection: options.connection }),
  }).catch(() => null);

  return { submitted: true, credentialId: signedCredentialId };
};
