import { Option, Record, Schema, pipe } from "effect";
import { Base64Url } from "effect/encoding";
import { passkeySiteUrl, type OrganizationPasskeyAssertion } from "jive-abstract-connector";

/**
 * npm's own security-key page (`auth/webauthn-login` in the www.npmjs.com client) posts this assertion. The connector
 * parses npm's page, asks `buildOrganizationPasskeyAssertion` (in `jive-abstract-connector`) to build and sign the
 * WebAuthn assertion through the installing organization server, and submits npm's form. It never holds the
 * organization's private key.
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

/** The path segments of npm's TFA / security-key settings page for `account`, or none when `account` is invalid. */
export const npmTfaSettingsPathSegments = (account: string): Option.Option<ReadonlyArray<string>> =>
  isNpmAccountName(account) ? Option.some(["settings", account, "tfa"]) : Option.none();

/**
 * Derives the validated npm TFA / security-key settings URL (`https://www.npmjs.com/settings/<account>/tfa`)
 * for a connected npm account, or none when `account` is not a valid npm username.
 */
export const npmTfaSettingsUrl = (account: string): Option.Option<string> =>
  Option.flatMap(npmTfaSettingsPathSegments(account), (pathSegments) => passkeySiteUrl({ rpId: NPM_RP_ID, pathSegments }));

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

export interface NpmSecurityKeyChallenge {
  readonly rpId: string;
  readonly origin: string;
  readonly challenge: Uint8Array;
}

/** Builds a signed WebAuthn assertion for npm's security-key ceremony (`buildOrganizationPasskeyAssertion`). */
export type NpmSecurityKeySigner = (request: NpmSecurityKeyChallenge) => Promise<OrganizationPasskeyAssertion>;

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

const decodeChallenge = (value: string): Option.Option<Uint8Array> =>
  /^[A-Za-z0-9_-]{1,4096}$/.test(value)
    ? Option.filter(Option.getSuccess(Base64Url.decode(value)), ({ length }) => length >= 16 && length <= 128)
    : Option.none();

/** A page this connector may answer: npm's own https site, with no user, password or fragment. */
const allowedPage = (url: URL): boolean => url.origin === `https://${NPM_RP_ID}` && url.username === "" && url.password === "" && url.hash === "";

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
      return Option.map(decodeChallenge(request.challenge), (challenge) => ({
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
  if (!URL.canParse(ceremony.action, page)) return unavailable("npm's security-key form posts somewhere other than its page");
  const action = new URL(ceremony.action, page);
  if (action.origin !== page.origin || action.username !== "" || action.password !== "" || action.hash !== "") {
    return unavailable("npm's security-key form posts somewhere other than its page");
  }
  const rpId = Option.getOrElse(ceremony.maybeRpId, () => page.hostname);
  try {
    const signed = await input.sign({ rpId, origin: page.origin, challenge: ceremony.challenge });
    if (Option.exists(ceremony.maybeAllowed, (allowed) => !allowed.includes(signed.credentialId))) {
      return unavailable("npm asked for a different security key");
    }
    const assertion = {
      type: "public-key",
      id: signed.credentialId,
      rawId: signed.credentialId,
      response: encodeResponse({
        clientDataJSON: Base64Url.encode(signed.clientDataJSON),
        authenticatorData: Base64Url.encode(signed.authenticatorData),
        signature: Base64Url.encode(signed.signature),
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
