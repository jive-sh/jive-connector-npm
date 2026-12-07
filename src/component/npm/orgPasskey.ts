import { seal } from "jive-abstract-connector";
import { approveNpmSecurityKey, fromBase64Url, NPM_RP_ID, ORG_PASSKEY_NPM_PATH, toBase64Url } from "../../npmSecurityKey";
import { env } from "../_generated/server";

/**
 * Asks this deployment to sign with the organization's npm passkey, then posts npm's security-key form.
 * The private key stays on the deployment. A fixture registry (loopback) does not call npm's website.
 * A challenge page, a missing route, or a missing passkey leaves the write waiting.
 */

const signBinding = (organizationId: string) => `npm-org-passkey:${organizationId}`;

const liveRegistry = (registryUrl: string | undefined): boolean => {
  try {
    const host = new URL(registryUrl ?? "https://registry.npmjs.org").hostname;
    return host !== "127.0.0.1" && host !== "localhost" && host !== "::1";
  } catch {
    return false;
  }
};

/** True when npm's page accepted the organization's assertion. False when this deployment could not finish it. */
export const submitOrgPasskey = async (organizationId: string, pageUrl: string): Promise<boolean> => {
  if (!liveRegistry(env.NPM_REGISTRY_URL)) return false;
  if (organizationId.length === 0 || organizationId.length > 200) return false;
  const site = env.CONVEX_SITE_URL;
  if (site === undefined || site === "") return false;
  const result = await approveNpmSecurityKey({
    pageUrl,
    sign: async (signedBytes) => {
      const sealed = await seal(env.CONNECTION_KEY, JSON.stringify({
        organizationId,
        rpId: NPM_RP_ID,
        challenge: toBase64Url(signedBytes),
        exp: Date.now() + 120_000,
      }), signBinding(organizationId));
      if (typeof sealed === "string") throw new Error("unusable");
      const response = await fetch(new URL(ORG_PASSKEY_NPM_PATH, site), {
        method: "POST",
        redirect: "manual",
        signal: AbortSignal.timeout(20_000),
        headers: { "content-type": "application/json", accept: "application/json" },
        body: JSON.stringify({ organizationId, keyVersion: sealed.keyVersion, sealed: sealed.sealed }),
      });
      if (!response.ok) throw new Error("refused");
      const body = await response.json() as { credentialId?: unknown; signature?: unknown };
      if (typeof body.credentialId !== "string" || typeof body.signature !== "string") throw new Error("refused");
      const signature = fromBase64Url(body.signature);
      if (signature === undefined || signature.length === 0) throw new Error("refused");
      return { credentialId: body.credentialId, signature };
    },
  });
  return result.status === "submitted";
};
