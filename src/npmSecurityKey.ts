import type { FunctionHandle } from "convex/server";

/**
 * npm's own security-key page (`auth/webauthn-login` in the www.npmjs.com client) posts this assertion. The connector
 * builds it and asks the installing organization server to sign via an internal Convex function handle
 * (`keys:signPasskeyInternal`). It never holds the organization's private key and never makes an HTTP loopback call.
 *
 * The page's script reads `window.__context__` (`headerName`, `hash`, `context`). "Use security key" calls
 * `navigator.credentials.get` and `submit`s JSON, `content-type: application/json`, with `x-requested-with`,
 * `manifest-hash`, and the context's header name set to `1`. A Cloudflare challenge is not something this solves:
 * the caller keeps the approval page.
 */

export const NPM_RP_ID = "www.npmjs.com";

const FUNCTION_HANDLE_PREFIX = "function://";
const PAGE_BYTES = 2_000_000;

/** Arguments expected by `jive-abstract-organization`'s internal `keys:signPasskeyInternal` action. */
export type OrgPasskeySignArgs = {
  readonly rpId: string;
  readonly credentialId?: string;
  readonly signedBytes: ArrayBuffer;
};

/** Result returned by `jive-abstract-organization`'s internal `keys:signPasskeyInternal` action (64-byte raw ECDSA `r||s`). */
export type OrgPasskeySignResult = {
  readonly credentialId: string;
  readonly publicKeySpki: string;
  readonly signature: ArrayBuffer;
};

/** Convex function handle pointing to the organization server's internal `keys:signPasskeyInternal` action. */
export type OrgPasskeySignerHandle = FunctionHandle<"action", OrgPasskeySignArgs, OrgPasskeySignResult>;

/** Whether `value` is a syntactically valid Convex function handle string (`function://...`). */
export const isPasskeySignerHandle = (value: string): value is OrgPasskeySignerHandle =>
  value.startsWith(FUNCTION_HANDLE_PREFIX) &&
  value.length > FUNCTION_HANDLE_PREFIX.length &&
  value.length <= 2048 &&
  !/[\s\r\n]/.test(value);

/**
 * Whether `account` is a valid npm username for constructing npm's TFA settings URL.
 * Rejects path traversal (`.`, `..`), path/query/fragment characters, whitespace, and oversized strings.
 */
export const isNpmAccountName = (account: string): boolean =>
  /^[A-Za-z0-9][A-Za-z0-9._-]{0,199}$/.test(account);

/**
 * Derives the validated npm TFA / security-key settings URL (`https://www.npmjs.com/settings/<account>/tfa`)
 * for a connected npm account. Returns `null` when `account` is not a valid npm username.
 */
export const npmTfaSetupUrl = (account: string): string | null => {
  if (!isNpmAccountName(account)) return null;
  const encoded = encodeURIComponent(account);
  const url = new URL(`https://${NPM_RP_ID}/settings/${encoded}/tfa`);
  if (url.origin !== `https://${NPM_RP_ID}` || url.pathname !== `/settings/${encoded}/tfa` || url.search !== "" || url.hash !== "") {
    return null;
  }
  return url.href;
};

/** Clear v1 onboarding instructions for registering the organization passkey via Jive's native OS Passkey Provider. */
export const npmPasskeySetupInstructions = (organization: string): string =>
  `Click Add Security Key and choose Jive (${organization})`;

export interface NpmPasskeySetup {
  readonly rpId: typeof NPM_RP_ID;
  readonly account: string;
  readonly tfaSetupUrl: string;
  readonly instructions: string;
}

/**
 * Deep-link metadata for the v1 connect flow: links straight to npm's TFA page for `account` with instructions
 * naming `organization`. Returns `null` when `account` or `organization` is invalid.
 */
export const npmPasskeySetup = (input: { readonly account: string; readonly organization: string }): NpmPasskeySetup | null => {
  const organization = input.organization.trim();
  if (organization.length === 0 || organization.length > 200 || /[\r\n]/.test(organization)) return null;
  const tfaSetupUrl = npmTfaSetupUrl(input.account);
  if (tfaSetupUrl === null) return null;
  return {
    rpId: NPM_RP_ID,
    account: input.account,
    tfaSetupUrl,
    instructions: npmPasskeySetupInstructions(organization),
  };
};

export interface NpmSecurityKeySign {
  readonly credentialId: string;
  /** 64-byte raw IEEE P1363 P-256 ECDSA signature (`r || s`), encoded to ASN.1 DER before posting. */
  readonly signature: Uint8Array;
}

/** Signs `signedBytes` (`authenticatorData || sha256(clientDataJSON)`). ECDSA then hashes those bytes once more. */
export type NpmSecurityKeySigner = (signedBytes: Uint8Array) => Promise<NpmSecurityKeySign>;

export type NpmSecurityKeyResult = { readonly status: "submitted" } | { readonly status: "unavailable"; readonly reason: string };

interface PageContext {
  readonly headerName: string;
  readonly hash: string;
  readonly challenge: Uint8Array;
  readonly rpId: string;
  readonly allowCredentials: ReadonlyArray<string> | undefined;
  readonly action: string;
  readonly csrftoken: string;
  readonly originalUrl: string | undefined;
  readonly isTfaEscalation: boolean | undefined;
  readonly isNewPublishAuthEscalation: boolean | undefined;
  readonly isNewPasswordResetFlowEscalation: boolean | undefined;
}

const unavailable = (reason: string): NpmSecurityKeyResult => ({ status: "unavailable", reason });

const bytesOf = (value: string): Uint8Array => new TextEncoder().encode(value);

const concat = (parts: ReadonlyArray<Uint8Array>): Uint8Array => {
  const out = new Uint8Array(parts.reduce((sum, part) => sum + part.length, 0));
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
};

const sha256 = async (bytes: Uint8Array): Promise<Uint8Array<ArrayBuffer>> => {
  // A fresh ArrayBuffer: digest rejects a view whose buffer is only ArrayBufferLike.
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return new Uint8Array(await crypto.subtle.digest("SHA-256", copy));
};

const encodeDerInteger = (bytes: Uint8Array): Uint8Array => {
  let start = 0;
  while (start < bytes.length - 1 && bytes[start] === 0) start++;
  const needsZeroPad = (bytes[start]! & 0x80) !== 0;
  const trimmedLength = bytes.length - start;
  const contentLength = trimmedLength + (needsZeroPad ? 1 : 0);
  const out = new Uint8Array(2 + contentLength);
  out[0] = 0x02;
  out[1] = contentLength;
  let offset = 2;
  if (needsZeroPad) out[offset++] = 0x00;
  out.set(bytes.subarray(start), offset);
  return out;
};

/**
 * Converts a 64-byte raw IEEE P1363 P-256 ECDSA signature (`r || s`, as returned by WebCrypto `crypto.subtle.sign`
 * and `keys:signPasskeyInternal`) into canonical ASN.1 DER `SEQUENCE { INTEGER r, INTEGER s }` per W3C WebAuthn §6.5.1.
 */
export const rawEcdsaToDer = (raw: Uint8Array): Uint8Array => {
  if (raw.byteLength !== 64) {
    throw new Error(`Expected 64-byte raw P-256 ECDSA signature, got ${raw.byteLength} bytes`);
  }
  const r = encodeDerInteger(raw.subarray(0, 32));
  const s = encodeDerInteger(raw.subarray(32, 64));
  const out = new Uint8Array(2 + r.byteLength + s.byteLength);
  out[0] = 0x30;
  out[1] = r.byteLength + s.byteLength;
  out.set(r, 2);
  out.set(s, 2 + r.byteLength);
  return out;
};

const splitSetCookieHeader = (header: string): ReadonlyArray<string> =>
  header.split(/,(?=\s*[^=;\s,]+=)/);

const extractCookieHeader = (headers: Headers): string | undefined => {
  const raw =
    typeof headers.getSetCookie === "function"
      ? headers.getSetCookie()
      : (() => {
          const combined = headers.get("set-cookie");
          return combined === null ? [] : splitSetCookieHeader(combined);
        })();
  const cookies = new Map<string, string>();
  for (const entry of raw) {
    const semi = entry.indexOf(";");
    const pair = (semi === -1 ? entry : entry.slice(0, semi)).trim();
    const eq = pair.indexOf("=");
    if (eq <= 0 || /[\r\n]/.test(pair)) continue;
    cookies.set(pair.slice(0, eq).trim(), pair);
  }
  if (cookies.size === 0) return undefined;
  return [...cookies.values()].join("; ");
};

export const toBase64Url = (bytes: Uint8Array): string => {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
};

export const fromBase64Url = (value: string): Uint8Array | undefined => {
  if (!/^[A-Za-z0-9_-]+$/.test(value) || value.length > 4096) return undefined;
  try {
    const base64 = value.replaceAll("-", "+").replaceAll("_", "/");
    const binary = atob(base64 + "=".repeat((4 - (base64.length % 4)) % 4));
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
    return bytes;
  } catch {
    return undefined;
  }
};

/** A page this connector may answer: npm's site, or a loopback fixture. */
const allowedPage = (url: URL): boolean => {
  if (url.username !== "" || url.password !== "" || url.hash !== "") return false;
  if (url.protocol === "https:" && url.hostname === NPM_RP_ID) return true;
  return url.protocol === "http:" && (url.hostname === "127.0.0.1" || url.hostname === "localhost");
};

const jsonObjectAt = (source: string, start: number): string | undefined => {
  if (source[start] !== "{") return undefined;
  let depth = 0;
  let mode: "code" | "string" = "code";
  let quote = "";
  for (let i = start; i < source.length; i++) {
    const char = source[i]!;
    if (mode === "string") {
      if (char === "\\") {
        i++;
        continue;
      }
      if (char === quote) mode = "code";
      continue;
    }
    if (char === "\"" || char === "'") {
      mode = "string";
      quote = char;
      continue;
    }
    if (char === "{") depth++;
    else if (char === "}") {
      depth--;
      if (depth === 0) return source.slice(start, i + 1);
    }
  }
  return undefined;
};

const readContext = (html: string): PageContext | undefined => {
  const marker = html.indexOf("window.__context__");
  if (marker < 0) return undefined;
  const equals = html.indexOf("=", marker + "window.__context__".length);
  if (equals < 0 || equals - marker > 40) return undefined;
  let cursor = equals + 1;
  while (html[cursor] === " " || html[cursor] === "\n" || html[cursor] === "\r" || html[cursor] === "\t") cursor++;
  const literal = jsonObjectAt(html, cursor);
  if (literal === undefined) return undefined;
  let parsed: unknown;
  try {
    parsed = JSON.parse(literal);
  } catch {
    return undefined;
  }
  if (parsed === null || typeof parsed !== "object") return undefined;
  const root = parsed as Record<string, unknown>;
  const headerName = root.headerName;
  const hash = root.hash;
  const props = root.context;
  if (typeof headerName !== "string" || !/^[A-Za-z0-9-]{1,64}$/.test(headerName)) return undefined;
  if (typeof hash !== "string" || hash.length < 1 || hash.length > 200 || /[\r\n]/.test(hash)) return undefined;
  if (props === null || typeof props !== "object") return undefined;
  const context = props as Record<string, unknown>;
  const options = context.publicKeyCredentialRequestOptions;
  if (options === null || typeof options !== "object") return undefined;
  const request = options as Record<string, unknown>;
  if (typeof request.challenge !== "string") return undefined;
  const challenge = fromBase64Url(request.challenge);
  if (challenge === undefined || challenge.length < 16 || challenge.length > 128) return undefined;
  if (typeof context.csrftoken !== "string" || context.csrftoken.length < 1 || context.csrftoken.length > 500) return undefined;
  if (typeof context.action !== "string" || context.action.length < 1 || context.action.length > 2000) return undefined;
  const rpId = typeof request.rpId === "string" && request.rpId.length > 0 && request.rpId.length <= 200 ? request.rpId : undefined;
  let allowCredentials: string[] | undefined;
  if (request.allowCredentials !== undefined) {
    if (!Array.isArray(request.allowCredentials)) return undefined;
    allowCredentials = [];
    for (const entry of request.allowCredentials) {
      if (entry === null || typeof entry !== "object" || typeof (entry as { id?: unknown }).id !== "string") return undefined;
      allowCredentials.push((entry as { id: string }).id);
    }
  }
  const flag = (name: string): boolean | undefined => {
    const value = context[name];
    return typeof value === "boolean" ? value : undefined;
  };
  return {
    headerName,
    hash,
    challenge,
    rpId: rpId ?? "",
    allowCredentials,
    action: context.action,
    csrftoken: context.csrftoken,
    originalUrl: typeof context.originalUrl === "string" && context.originalUrl.length <= 2000 ? context.originalUrl : undefined,
    isTfaEscalation: flag("isTfaEscalation"),
    isNewPublishAuthEscalation: flag("isNewPublishAuthEscalation"),
    isNewPasswordResetFlowEscalation: flag("isNewPasswordResetFlowEscalation"),
  };
};

const challenged = (response: Response, html: string): boolean =>
  response.status === 403 || response.status === 503 || response.headers.has("cf-mitigated") ||
  (html.includes("Just a moment") && !html.includes("window.__context__"));

/**
 * Fetches npm's security-key page, has `sign` produce the organization's assertion, and posts the form npm's page posts.
 * `sign` is the installing deployment's keychain. A challenge page, a missing ceremony, or a key npm did not ask for
 * returns `unavailable` and posts nothing.
 */
export const approveNpmSecurityKey = async (input: {
  readonly pageUrl: string;
  readonly sign: NpmSecurityKeySigner;
  readonly fetch?: typeof fetch;
}): Promise<NpmSecurityKeyResult> => {
  let page: URL;
  try {
    page = new URL(input.pageUrl);
  } catch {
    return unavailable("npm's security-key page is not a URL this connector can answer");
  }
  if (!allowedPage(page)) return unavailable("npm's security-key page is not on www.npmjs.com");
  const fetchImpl = input.fetch ?? fetch;
  let response: Response;
  try {
    response = await fetchImpl(page, { redirect: "manual", signal: AbortSignal.timeout(20_000), headers: { accept: "text/html" } });
  } catch {
    return unavailable("npm's security-key page could not be read");
  }
  const html = await response.text().catch(() => "");
  if (html.length > PAGE_BYTES || challenged(response, html)) return unavailable("npm's security-key page is behind a challenge");
  if (!response.ok) return unavailable("npm's security-key page could not be read");
  const context = readContext(html);
  if (context === undefined) return unavailable("npm's security-key page has no WebAuthn ceremony");
  const rpId = context.rpId === "" ? page.hostname : context.rpId;
  let signed: NpmSecurityKeySign;
  try {
    const clientDataJSON = bytesOf(JSON.stringify({
      type: "webauthn.get",
      challenge: toBase64Url(context.challenge),
      origin: page.origin,
      crossOrigin: false,
    }));
    const authenticatorData = concat([await sha256(bytesOf(rpId)), new Uint8Array([0x05, 0, 0, 0, 0])]);
    signed = await input.sign(concat([authenticatorData, await sha256(clientDataJSON)]));
    if (context.allowCredentials !== undefined && !context.allowCredentials.includes(signed.credentialId)) {
      return unavailable("npm asked for a different security key");
    }
    const action = new URL(context.action, page);
    if (action.origin !== page.origin || action.username !== "" || action.password !== "" || action.hash !== "") {
      return unavailable("npm's security-key form posts somewhere other than its page");
    }
    const derSignature = rawEcdsaToDer(signed.signature);
    const assertion = {
      type: "public-key",
      id: signed.credentialId,
      rawId: signed.credentialId,
      response: {
        clientDataJSON: toBase64Url(clientDataJSON),
        authenticatorData: toBase64Url(authenticatorData),
        signature: toBase64Url(derSignature),
        userHandle: null,
      },
      clientExtensionResults: {},
    };
    const body: Record<string, unknown> = { formName: "webauthn" };
    if (context.isTfaEscalation !== undefined) body.isTfaEscalation = context.isTfaEscalation;
    if (context.isNewPublishAuthEscalation !== undefined) body.isNewPublishAuthEscalation = context.isNewPublishAuthEscalation;
    if (context.isNewPasswordResetFlowEscalation !== undefined) body.isNewPasswordResetFlowEscalation = context.isNewPasswordResetFlowEscalation;
    body.webAuthnAssertion = assertion;
    body.didOptForCooldown = false;
    if (context.originalUrl !== undefined) body.originalUrl = context.originalUrl;
    body.csrftoken = context.csrftoken;
    body.errorCount = 0;
    const cookie = extractCookieHeader(response.headers);
    const postHeaders: Record<string, string> = {
      "content-type": "application/json",
      "x-requested-with": "XMLHttpRequest",
      "manifest-hash": context.hash,
      [context.headerName]: "1",
    };
    if (cookie !== undefined) postHeaders.cookie = cookie;
    const posted = await fetchImpl(action, {
      method: "POST",
      redirect: "manual",
      signal: AbortSignal.timeout(20_000),
      headers: postHeaders,
      body: JSON.stringify(body),
    });
    if (posted.status === 403 || posted.headers.has("cf-mitigated")) return unavailable("npm's security-key page is behind a challenge");
    const text = await posted.text();
    if (posted.status !== 200) return unavailable("npm did not accept the organization's passkey");
    let parsed: unknown;
    try {
      parsed = JSON.parse(text);
    } catch {
      return unavailable("npm did not accept the organization's passkey");
    }
    if (parsed !== null && typeof parsed === "object" && typeof (parsed as { errorCount?: unknown }).errorCount === "number" &&
      (parsed as { errorCount: number }).errorCount > 0) {
      return unavailable("npm did not accept the organization's passkey");
    }
    return { status: "submitted" };
  } catch {
    return unavailable("the organization's passkey could not answer npm");
  }
};
