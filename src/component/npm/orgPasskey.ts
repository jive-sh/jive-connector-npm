import { Effect, Option } from "effect";
import { Base64Url } from "effect/encoding";
import {
  rawEcdsaToDer,
  recordSetupStep,
  signWithOrganizationPasskey,
  type OrganizationPasskeyAssertion,
  type PasskeySignature,
  type SystemCtx,
  type SystemFailure,
} from "jive-abstract-connector";
import { approveNpmSecurityKey } from "../../npmSecurityKey";
import { internal } from "../_generated/api";
import type { ActionCtx } from "../_generated/server";

/**
 * Answers npm's security-key page with the organization's passkey. The organization's server signs, for npm's site
 * only; the private key never leaves it. A missing signer, a missing passkey or a Cloudflare challenge leaves the write
 * waiting.
 */

export type PasskeyActionCtx = Pick<ActionCtx, "runQuery" | "runMutation" | "runAction">;

/** npm's setup step in an account's status: the organization's passkey is a security key of the npm account. */
export const PASSKEY_STEP = "passkey";

/** Signing request passed to a runtime-neutral `PasskeySignerAdapter`. */
export interface PasskeySignRequest {
  readonly organization: string;
  readonly rpId: string;
  readonly maybeCredentialId: Option.Option<string>;
  readonly signedBytes: ArrayBuffer;
}

/**
 * Runtime-neutral passkey signer port matching `jive-abstract-connector`'s `PasskeySignerClient` shape.
 * Decouples WebAuthn assertion assembly from Convex's `ctx.runQuery`/`ctx.runAction` so both Convex and Worker
 * runtimes share the same ceremony logic.
 */
export interface PasskeySignerAdapter {
  readonly isConfigured: (organization: string) => Promise<boolean>;
  readonly sign: (request: PasskeySignRequest) => Effect.Effect<PasskeySignature, SystemFailure>;
}

export interface BuildOrganizationPasskeyAssertionInput {
  readonly organization: string;
  readonly rpId: string;
  readonly origin: string;
  readonly challenge: Uint8Array;
  readonly maybeCredentialId: Option.Option<string>;
}

export interface SubmitOrgPasskeyInput {
  readonly organization: string;
  readonly pageUrl: string;
  /** The credential the connection names, when it names one. */
  readonly maybeCredentialId: Option.Option<string>;
}

export type SubmitOrgPasskeyResult = { readonly submitted: true; readonly credentialId: string } | { readonly submitted: false; readonly reason: string };

/** Flags of the authenticator data: user present (UP) and user verified (UV). */
const USER_PRESENT = 0x01;
const USER_VERIFIED = 0x04;
/** The organization's server keeps no signature counter, which WebAuthn writes as zero. */
const SIGNATURE_COUNTER = [0, 0, 0, 0];

const failure = (message: string): SystemFailure => ({ _tag: "SystemFailure", message, maybeCode: Option.none() });

const urlOf = Option.liftThrowable((text: string) => new URL(text));

const siteOf = (host: string): Option.Option<URL> => Option.filter(urlOf(`https://${host}`), (site) => site.host === host && site.hostname === host);

/**
 * Whether `origin` is exactly an https origin, as a URL serializes it, at `rpId`'s site or a subdomain of it: the
 * origins WebAuthn lets sign for that relying party (https://www.w3.org/TR/webauthn-3/#rp-id).
 */
const isPasskeySiteOrigin = (input: { readonly rpId: string; readonly origin: string }): boolean =>
  Option.isSome(siteOf(input.rpId)) &&
  Option.exists(
    urlOf(input.origin),
    (url) => url.protocol === "https:" && url.origin === input.origin && (url.hostname === input.rpId || url.hostname.endsWith(`.${input.rpId}`)),
  );

const textBytes = (text: string): Uint8Array<ArrayBuffer> => new TextEncoder().encode(text);

const concatBytes = (parts: ReadonlyArray<Uint8Array>): Uint8Array<ArrayBuffer> => Uint8Array.from(parts.flatMap((part) => [...part]));

const sha256 = (bytes: Uint8Array): Effect.Effect<Uint8Array<ArrayBuffer>> =>
  Effect.map(
    Effect.promise(() => crypto.subtle.digest("SHA-256", Uint8Array.from(bytes))),
    (digest) => new Uint8Array(digest),
  );

const clientDataJSONOf = (input: { readonly challenge: Uint8Array; readonly origin: string }): Uint8Array<ArrayBuffer> =>
  textBytes(JSON.stringify({ type: "webauthn.get", challenge: Base64Url.encode(input.challenge), origin: input.origin, crossOrigin: false }));

const authenticatorDataFor = (rpId: string): Effect.Effect<Uint8Array<ArrayBuffer>> =>
  Effect.map(sha256(textBytes(rpId)), (rpIdHash) => concatBytes([rpIdHash, Uint8Array.from([USER_PRESENT | USER_VERIFIED, ...SIGNATURE_COUNTER])]));

/**
 * Builds and signs a WebAuthn assertion (`navigator.credentials.get`) using an injected `PasskeySignerAdapter`.
 * Enforces that `origin` is an https origin of `rpId` before invoking the signer and encodes the raw 64-byte P-256
 * signature (`r || s`) as ASN.1 DER.
 */
export const buildOrganizationPasskeyAssertionWithSigner = (
  signer: PasskeySignerAdapter,
  input: BuildOrganizationPasskeyAssertionInput,
): Effect.Effect<OrganizationPasskeyAssertion, SystemFailure> =>
  Effect.gen(function* () {
    const { organization, rpId, origin, challenge, maybeCredentialId } = input;
    if (!isPasskeySiteOrigin({ rpId, origin })) return yield* Effect.fail(failure(`${origin} is no https origin of ${rpId}`));
    const clientDataJSON = clientDataJSONOf({ challenge, origin });
    const authenticatorData = yield* authenticatorDataFor(rpId);
    const signedBytes = concatBytes([authenticatorData, yield* sha256(clientDataJSON)]);
    const { credentialId, signature } = yield* signer.sign({ organization, rpId, maybeCredentialId, signedBytes: signedBytes.buffer });
    const maybeDer = rawEcdsaToDer(new Uint8Array(signature));
    if (Option.isNone(maybeDer)) return yield* Effect.fail(failure(`the organization's passkey for ${rpId} gave no P-256 signature`));
    return { credentialId, clientDataJSON, authenticatorData, signature: maybeDer.value };
  });

const isFunctionHandle = (signer: string): boolean => signer.startsWith("function://");

/** Bridges Convex's per-organization passkey signer handle to the runtime-neutral `PasskeySignerAdapter` port. */
export const convexPasskeySignerAdapter = (ctx: SystemCtx): PasskeySignerAdapter => ({
  isConfigured: async (organization) => {
    const maybeSigner = Option.fromNullishOr(await ctx.runQuery(internal.connection.passkeySignerOf, { organization }));
    return Option.exists(maybeSigner, ({ signer }) => isFunctionHandle(signer));
  },
  sign: (request) => signWithOrganizationPasskey(ctx, request),
});

/** Convex wrapper around `buildOrganizationPasskeyAssertionWithSigner` backed by `connection:passkeySignerOf`. */
export const buildOrganizationPasskeyAssertion = (
  ctx: SystemCtx,
  input: BuildOrganizationPasskeyAssertionInput,
): Effect.Effect<OrganizationPasskeyAssertion, SystemFailure> => {
  return buildOrganizationPasskeyAssertionWithSigner(convexPasskeySignerAdapter(ctx), input);
};

/** Signs npm's security-key ceremony with an injected `PasskeySignerAdapter` and submits the assertion to npm's page. */
export const submitOrgPasskeyWithSigner = async (
  signer: PasskeySignerAdapter,
  input: SubmitOrgPasskeyInput,
  send: typeof fetch = fetch,
): Promise<SubmitOrgPasskeyResult> => {
  const { organization, pageUrl, maybeCredentialId } = input;
  let maybeSigned = Option.none<string>();
  const result = await approveNpmSecurityKey({
    pageUrl,
    fetch: send,
    sign: async ({ rpId, origin, challenge }) => {
      const assertion = await Effect.runPromise(
        buildOrganizationPasskeyAssertionWithSigner(signer, {
          organization,
          rpId,
          origin,
          challenge,
          maybeCredentialId,
        }),
      );
      maybeSigned = Option.some(assertion.credentialId);
      return assertion;
    },
  });
  if (result.status !== "submitted") return { submitted: false, reason: result.reason };
  if (Option.isNone(maybeSigned)) return { submitted: false, reason: "the organization's passkey could not answer npm" };

  return { submitted: true, credentialId: maybeSigned.value };
};

/** Signs npm's security-key ceremony with the organization's passkey and submits the assertion to npm's page. */
export const submitOrgPasskey = async (ctx: PasskeyActionCtx, input: SubmitOrgPasskeyInput): Promise<SubmitOrgPasskeyResult> => {
  const { organization, pageUrl } = input;
  const maybeKnown = Option.fromNullishOr(await ctx.runQuery(internal.passkeyReference.forOrganization, { organization }));
  const maybeCredentialId = Option.orElse(input.maybeCredentialId, () => maybeKnown);
  return submitOrgPasskeyWithSigner(convexPasskeySignerAdapter(ctx), { organization, pageUrl, maybeCredentialId });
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
