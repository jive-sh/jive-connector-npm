import { Array as Arr, Option, Record, Schema, pipe } from "effect";

/**
 * npm's own security-key page (`auth/webauthn-login` in the www.npmjs.com client) posts this assertion. The connector
 * builds it and asks the installing organization server to sign it. It never holds the organization's private key.
 *
 * The page's script reads `window.__context__` (`headerName`, `hash`, `context`). "Use security key" calls
 * `navigator.credentials.get` and `submit`s JSON, `content-type: application/json`, with `x-requested-with`,
 * `manifest-hash`, and the context's header name set to `1`. A Cloudflare challenge is not something this solves:
 * the caller keeps the approval page.
 */

export const NPM_RP_ID = "www.npmjs.com";

const PAGE_BYTES = 2_000_000;

/**
 * Whether `account` is a valid npm username for constructing npm's TFA settings URL.
 * Rejects path traversal (`.`, `..`), path/query/fragment characters, whitespace, and oversized strings.
 */
export const isNpmAccountName = (account: string): boolean => /^[A-Za-z0-9][A-Za-z0-9._-]{0,199}$/.test(account);

/**
 * Derives the validated npm TFA / security-key settings URL (`https://www.npmjs.com/settings/<account>/tfa`)
 * for a connected npm account, or none when `account` is not a valid npm username.
 */
export const npmTfaSettingsUrl = (account: string): Option.Option<string> => {
  if (!isNpmAccountName(account)) return Option.none();
  const encoded = encodeURIComponent(account);
  const url = new URL(`https://${NPM_RP_ID}/settings/${encoded}/tfa`);
  const isSettingsPage = url.origin === `https://${NPM_RP_ID}` && url.pathname === `/settings/${encoded}/tfa` && url.search === "" && url.hash === "";
  return isSettingsPage ? Option.some(url.href) : Option.none();
};

/** Clear v1 onboarding instructions for registering the organization passkey via Jive's native OS Passkey Provider. */
export const npmPasskeySetupInstructions = (organization: string): string => `Click Add Security Key and choose Jive (${organization})`;

export interface NpmPasskeySetup {
  readonly rpId: typeof NPM_RP_ID;
  readonly account: string;
  readonly tfaSetupUrl: string;
  readonly instructions: string;
}

/**
 * Deep-link metadata for the v1 connect flow: links straight to npm's TFA page for `account` with instructions
 * naming `organization`, or none when `account` or `organization` is invalid.
 */
export const npmPasskeySetupOf = (input: { readonly account: string; readonly organization: string }): Option.Option<NpmPasskeySetup> => {
  const organization = input.organization.trim();
  if (organization.length === 0 || organization.length > 200 || /[\r\n]/.test(organization)) return Option.none();
  return Option.map(npmTfaSettingsUrl(input.account), (tfaSetupUrl) => ({
    rpId: NPM_RP_ID,
    account: input.account,
    tfaSetupUrl,
    instructions: npmPasskeySetupInstructions(organization),
  }));
};

export interface NpmSecurityKeySign {
  readonly credentialId: string;
  /** 64-byte raw IEEE P1363 P-256 ECDSA signature (`r || s`), encoded to ASN.1 DER before posting. */
  readonly signature: Uint8Array;
}

/** Signs `signedBytes` (`authenticatorData || sha256(clientDataJSON)`). ECDSA then hashes those bytes once more. */
export type NpmSecurityKeySigner = (signedBytes: Uint8Array) => Promise<NpmSecurityKeySign>;

export type NpmSecurityKeyResult = { readonly status: "submitted" } | { readonly status: "unavailable"; readonly reason: string };

/** What the page may lack, or have as something this doesn't read. */
const Lenient = Schema.OptionFromOptionalKey(Schema.Unknown);
const textOf = (longest: number) => Schema.String.check(Schema.isMinLength(1), Schema.isMaxLength(longest));

/** The parts of the page's `window.__context__` this answers with. */
const PageContext = Schema.fromJsonString(
  Schema.Struct({
    headerName: Schema.String.check(Schema.isPattern(/^[A-Za-z0-9-]{1,64}$/)),
    hash: Schema.String.check(Schema.isPattern(/^[^\r\n]{1,200}$/)),
    context: Schema.Struct({
      publicKeyCredentialRequestOptions: Schema.Struct({
        challenge: Schema.String,
        rpId: Lenient,
        allowCredentials: Schema.OptionFromOptionalKey(Schema.Array(Schema.Struct({ id: Schema.String }))),
      }),
      csrftoken: textOf(500),
      action: textOf(2000),
      originalUrl: Lenient,
      isTfaEscalation: Lenient,
      isNewPublishAuthEscalation: Lenient,
      isNewPasswordResetFlowEscalation: Lenient,
    }),
  }),
);

interface Ceremony {
  readonly headerName: string;
  readonly hash: string;
  readonly challenge: Uint8Array;
  /** None when the page names none, and its own host is the one. */
  readonly maybeRpId: Option.Option<string>;
  /** The keys npm accepts, or none when it names none and any will do. */
  readonly maybeAllowed: Option.Option<ReadonlyArray<string>>;
  readonly action: string;
  readonly csrftoken: string;
  readonly maybeOriginalUrl: Option.Option<string>;
  /** The page's flags that are set to true or false, which its form sends back. */
  readonly flags: Readonly<Record<string, boolean>>;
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
  const firstSet = bytes.findIndex((byte) => byte !== 0);
  // Zero is one byte. A first byte of 0x80 or more would read as a negative number, so a zero goes in front.
  const trimmed = bytes.subarray(firstSet === -1 ? bytes.length - 1 : firstSet);
  const content = Option.exists(Arr.head([...trimmed]), (first) => first >= 0x80) ? [0x00, ...trimmed] : [...trimmed];
  return Uint8Array.from([0x02, content.length, ...content]);
};

/**
 * Converts a 64-byte raw IEEE P1363 P-256 ECDSA signature (`r || s`, as returned by WebCrypto `crypto.subtle.sign`
 * and the organization's server) into canonical ASN.1 DER `SEQUENCE { INTEGER r, INTEGER s }` per W3C WebAuthn §6.5.1.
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

const splitSetCookieHeader = (header: string): ReadonlyArray<string> => header.split(/,(?=\s*[^=;\s,]+=)/);

const extractCookieHeader = (headers: Headers): Option.Option<string> => {
  const raw =
    typeof headers.getSetCookie === "function"
      ? headers.getSetCookie()
      : Option.match(Option.fromNullOr(headers.get("set-cookie")), { onNone: () => [], onSome: splitSetCookieHeader });
  const cookies = new Map<string, string>();
  for (const entry of raw) {
    const semi = entry.indexOf(";");
    const pair = (semi === -1 ? entry : entry.slice(0, semi)).trim();
    const eq = pair.indexOf("=");
    if (eq <= 0 || /[\r\n]/.test(pair)) continue;
    cookies.set(pair.slice(0, eq).trim(), pair);
  }
  return cookies.size === 0 ? Option.none() : Option.some([...cookies.values()].join("; "));
};

export const toBase64Url = (bytes: Uint8Array): string => {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
};

/** The bytes, or none when the text is no base64url or is longer than anything npm's page holds. */
export const bytesOfBase64Url = (value: string): Option.Option<Uint8Array> => {
  if (!/^[A-Za-z0-9_-]+$/.test(value) || value.length > 4096) return Option.none();
  const base64 = value.replaceAll("-", "+").replaceAll("_", "/");
  const maybeBinary = Option.liftThrowable(atob)(base64 + "=".repeat((4 - (base64.length % 4)) % 4));
  return Option.map(maybeBinary, (binary) => Uint8Array.from(binary, (character) => character.charCodeAt(0)));
};

/** A page this connector may answer: npm's site, or a loopback fixture. */
const allowedPage = (url: URL): boolean => {
  if (url.username !== "" || url.password !== "" || url.hash !== "") return false;
  if (url.protocol === "https:" && url.hostname === NPM_RP_ID) return true;
  return url.protocol === "http:" && (url.hostname === "127.0.0.1" || url.hostname === "localhost");
};

/** The text of the object that starts at `start`, or none when none does or it never ends. */
const jsonObjectAt = (source: string, start: number): Option.Option<string> => {
  if (source.charAt(start) !== "{") return Option.none();
  let depth = 0;
  let mode: "code" | "string" = "code";
  let quote = "";
  for (let i = start; i < source.length; i++) {
    const char = source.charAt(i);
    if (mode === "string") {
      if (char === "\\") {
        i++;
        continue;
      }
      if (char === quote) mode = "code";
      continue;
    }
    if (char === '"' || char === "'") {
      mode = "string";
      quote = char;
      continue;
    }
    if (char === "{") depth++;
    else if (char === "}") {
      depth--;
      if (depth === 0) return Option.some(source.slice(start, i + 1));
    }
  }
  return Option.none();
};

/** The object npm's page gives its own script, or none when the page has none where it always is. */
const contextIn = (html: string): Option.Option<string> => {
  const marker = html.indexOf("window.__context__");
  if (marker < 0) return Option.none();
  const equals = html.indexOf("=", marker + "window.__context__".length);
  if (equals < 0 || equals - marker > 40) return Option.none();
  let cursor = equals + 1;
  while (cursor < html.length && " \n\r\t".includes(html.charAt(cursor))) cursor++;
  return jsonObjectAt(html, cursor);
};

const isBoolean = (value: unknown): value is boolean => typeof value === "boolean";

/** What the page asks a security key for, or none when any of it is missing or isn't what npm's page holds. */
const ceremonyIn = (html: string): Option.Option<Ceremony> =>
  pipe(
    contextIn(html),
    Option.flatMap(Schema.decodeUnknownOption(PageContext)),
    Option.flatMap(({ headerName, hash, context }) => {
      const { publicKeyCredentialRequestOptions: request, action, csrftoken, originalUrl } = context;
      const maybeChallenge = Option.filter(bytesOfBase64Url(request.challenge), ({ length }) => length >= 16 && length <= 128);
      return Option.map(maybeChallenge, (challenge) => ({
        headerName,
        hash,
        challenge,
        maybeRpId: Option.filter(request.rpId, (rpId): rpId is string => typeof rpId === "string" && rpId.length > 0 && rpId.length <= 200),
        maybeAllowed: Option.map(request.allowCredentials, (allowed) => allowed.map(({ id }) => id)),
        action,
        csrftoken,
        maybeOriginalUrl: Option.filter(originalUrl, (url): url is string => typeof url === "string" && url.length <= 2000),
        flags: Record.getSomes({
          isTfaEscalation: Option.filter(context.isTfaEscalation, isBoolean),
          isNewPublishAuthEscalation: Option.filter(context.isNewPublishAuthEscalation, isBoolean),
          isNewPasswordResetFlowEscalation: Option.filter(context.isNewPasswordResetFlowEscalation, isBoolean),
        }),
      }));
    }),
  );

/** A key's answer as npm's own page posts it. No user handle goes with it, which is null there. */
const encodeResponse = Schema.encodeSync(
  Schema.Struct({
    clientDataJSON: Schema.String,
    authenticatorData: Schema.String,
    signature: Schema.String,
    userHandle: Schema.OptionFromNullOr(Schema.String),
  }),
);

const Json = Schema.fromJsonString(Schema.Unknown);
const Errors = Schema.Struct({ errorCount: Schema.Number });
/** Whether npm's answer to the form is JSON that counts no error. */
const accepts = (answer: string): boolean =>
  Option.exists(
    Schema.decodeUnknownOption(Json)(answer),
    (parsed) => !Option.exists(Schema.decodeUnknownOption(Errors)(parsed), ({ errorCount }) => errorCount > 0),
  );

const challenged = (response: Response, html: string): boolean =>
  response.status === 403 ||
  response.status === 503 ||
  response.headers.has("cf-mitigated") ||
  (html.includes("Just a moment") && !html.includes("window.__context__"));

/**
 * Fetches npm's security-key page, has `sign` produce the organization's assertion, and posts the form npm's page posts.
 * `sign` is the installing deployment's keychain. A challenge page, a missing ceremony, or a key npm did not ask for
 * returns `unavailable` and posts nothing.
 */
export const approveNpmSecurityKey = async (input: {
  readonly pageUrl: string;
  readonly sign: NpmSecurityKeySigner;
  readonly fetch: typeof fetch;
}): Promise<NpmSecurityKeyResult> => {
  if (!URL.canParse(input.pageUrl)) return unavailable("npm's security-key page is not a URL this connector can answer");
  const page = new URL(input.pageUrl);
  if (!allowedPage(page)) return unavailable("npm's security-key page is not on www.npmjs.com");
  // Called by a name of its own: a runtime's fetch refuses to be called as another object's method.
  const { fetch: send } = input;
  const maybeResponse = await send(page, { redirect: "manual", signal: AbortSignal.timeout(20_000), headers: { accept: "text/html" } }).then(
    (answered) => Option.some(answered),
    () => Option.none<Response>(),
  );
  if (Option.isNone(maybeResponse)) return unavailable("npm's security-key page could not be read");
  const response = maybeResponse.value;
  const html = await response.text().catch(() => "");
  if (html.length > PAGE_BYTES || challenged(response, html)) return unavailable("npm's security-key page is behind a challenge");
  if (!response.ok) return unavailable("npm's security-key page could not be read");
  const maybeCeremony = ceremonyIn(html);
  if (Option.isNone(maybeCeremony)) return unavailable("npm's security-key page has no WebAuthn ceremony");
  const ceremony = maybeCeremony.value;
  const rpId = Option.getOrElse(ceremony.maybeRpId, () => page.hostname);
  try {
    const clientDataJSON = bytesOf(
      JSON.stringify({
        type: "webauthn.get",
        challenge: toBase64Url(ceremony.challenge),
        origin: page.origin,
        crossOrigin: false,
      }),
    );
    const authenticatorData = concat([await sha256(bytesOf(rpId)), new Uint8Array([0x05, 0, 0, 0, 0])]);
    const signed = await input.sign(concat([authenticatorData, await sha256(clientDataJSON)]));
    if (Option.exists(ceremony.maybeAllowed, (allowed) => !allowed.includes(signed.credentialId))) {
      return unavailable("npm asked for a different security key");
    }
    const action = new URL(ceremony.action, page);
    if (action.origin !== page.origin || action.username !== "" || action.password !== "" || action.hash !== "") {
      return unavailable("npm's security-key form posts somewhere other than its page");
    }
    const derSignature = rawEcdsaToDer(signed.signature);
    const assertion = {
      type: "public-key",
      id: signed.credentialId,
      rawId: signed.credentialId,
      response: encodeResponse({
        clientDataJSON: toBase64Url(clientDataJSON),
        authenticatorData: toBase64Url(authenticatorData),
        signature: toBase64Url(derSignature),
        userHandle: Option.none(),
      }),
      clientExtensionResults: {},
    };
    const body = {
      formName: "webauthn",
      ...ceremony.flags,
      webAuthnAssertion: assertion,
      didOptForCooldown: false,
      ...Record.getSomes({ originalUrl: ceremony.maybeOriginalUrl }),
      csrftoken: ceremony.csrftoken,
      errorCount: 0,
    };
    const postHeaders = {
      "content-type": "application/json",
      "x-requested-with": "XMLHttpRequest",
      "manifest-hash": ceremony.hash,
      [ceremony.headerName]: "1",
      ...Record.getSomes({ cookie: extractCookieHeader(response.headers) }),
    };
    const posted = await send(action, {
      method: "POST",
      redirect: "manual",
      signal: AbortSignal.timeout(20_000),
      headers: postHeaders,
      body: JSON.stringify(body),
    });
    if (posted.status === 403 || posted.headers.has("cf-mitigated")) return unavailable("npm's security-key page is behind a challenge");
    const text = await posted.text();
    if (posted.status !== 200) return unavailable("npm did not accept the organization's passkey");
    return accepts(text) ? { status: "submitted" } : unavailable("npm did not accept the organization's passkey");
  } catch {
    return unavailable("the organization's passkey could not answer npm");
  }
};
