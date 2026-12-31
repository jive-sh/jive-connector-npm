import { Option, Schema } from "effect";
import type { DeviceCodeGrant } from "jive-abstract-connector";
import { NPM_SESSION_MINUTES } from "./credential";

export const NPM_LOGIN_ORIGIN = "https://www.npmjs.com";
const LOGIN_WINDOW_MS = 10 * 60 * 1000;
const SESSION_MS = NPM_SESSION_MINUTES * 60 * 1000;
const POLL_MS = 5000;
export type WebLoginAnswer = { status: "pending"; extraMs: number } | { status: "expired" } | { status: "connected"; token: string; expiresAt: number };
export type WebApprovalAnswer = { status: "pending" } | { status: "expired" } | { status: "approved"; otp: string };

/**
 * Whether npm's done endpoint hasn't settled yet. npm binds each login/approval done URL to the originating egress IP
 * and answers 403 `{"message":"forbidden"}` from any other IP; Convex actions egress from multiple IPs, so 403 is
 * treated as pending alongside 202, 429, and 5xx until a poll lands on the originating IP or the window expires.
 */
const saysNothingYet = ({ status }: Response): boolean => status === 202 || status === 403 || status === 429 || status >= 500;

const registry = (registryUrl: string) => {
  const url = new URL(registryUrl);
  if ((url.protocol !== "https:" && !(url.protocol === "http:" && url.hostname === "127.0.0.1")) || url.username || url.password) {
    throw new Error("The npm registry URL is unavailable.");
  }
  return url;
};

/** The address, if it is one on `origin` below `prefix` that carries no user, password or fragment. */
function addressOn(value: string, origin: string, prefix: string): Option.Option<URL> {
  if (value.length > 4096 || !URL.canParse(value)) return Option.none();
  const url = new URL(value);
  return url.origin === origin && url.pathname.startsWith(prefix) && !url.username && !url.password && !url.hash ? Option.some(url) : Option.none();
}

const Login = Schema.fromJsonString(Schema.Struct({ loginUrl: Schema.String, doneUrl: Schema.String }));
/** What a login's approval is polled with. It stays sealed in the component. */
const DeviceCode = Schema.fromJsonString(Schema.Struct({ poll: Schema.String, startedAt: Schema.Int }));
const encodeDeviceCode = Schema.encodeSync(DeviceCode);
const Done = Schema.fromJsonString(Schema.Struct({ token: Schema.OptionFromOptionalKey(Schema.Unknown) }));

/** The token in npm's answer, or none when it holds something else. An answer that is no JSON object throws, and the error never quotes it. */
async function tokenIn(response: Response, isToken: (value: string) => boolean): Promise<Option.Option<string>> {
  const { token } = Option.getOrThrowWith(Schema.decodeUnknownOption(Done)(await response.text()), () => new Error("npm's answer can't be read"));
  return Option.filter(token, (value): value is string => typeof value === "string" && isToken(value));
}

/** An approved npm browser login needs only the link; the registry's separate polling URL stays sealed in the component. */
export async function beginWebLogin(registryUrl: string): Promise<Option.Option<DeviceCodeGrant>> {
  const startedAt = Date.now();
  const base = registry(registryUrl);
  const response = await fetch(new URL("/-/v1/login", base), {
    method: "POST",
    redirect: "manual",
    signal: AbortSignal.timeout(20_000),
    headers: { "content-type": "application/json", "npm-auth-type": "web", accept: "application/json" },
    body: "{}",
  });
  if (!response.ok) return Option.none();
  const maybeAddresses = Option.flatMap(Schema.decodeUnknownOption(Login)(await response.text()), ({ loginUrl, doneUrl }) =>
    Option.all({ browser: addressOn(loginUrl, NPM_LOGIN_ORIGIN, "/login"), poll: addressOn(doneUrl, base.origin, "/-/") }),
  );
  return Option.map(
    Option.filter(maybeAddresses, ({ browser, poll }) => browser.href !== poll.href),
    ({ browser, poll }) => ({
      deviceCode: encodeDeviceCode({ poll: poll.href, startedAt }),
      userCode: "",
      maybeVerificationUrl: Option.none(),
      maybeVerificationUrlComplete: Option.some(browser.href),
      expiresAt: startedAt + LOGIN_WINDOW_MS,
      intervalMs: POLL_MS,
    }),
  );
}

export async function pollWebLogin(deviceCode: string, registryUrl: string): Promise<WebLoginAnswer> {
  const base = registry(registryUrl);
  const maybeLogin = Option.flatMap(Schema.decodeUnknownOption(DeviceCode)(deviceCode), ({ poll, startedAt }) =>
    Option.map(addressOn(poll, base.origin, "/-/"), (url) => ({ url, startedAt })),
  );
  if (Option.isNone(maybeLogin) || maybeLogin.value.startedAt + LOGIN_WINDOW_MS <= Date.now()) return { status: "expired" };
  const { url, startedAt } = maybeLogin.value;
  // A registry outage or rate limit is no answer about the sign-in, so the login keeps waiting until its window closes.
  const maybeResponse = await fetch(url, { redirect: "manual", signal: AbortSignal.timeout(20_000), headers: { accept: "application/json" } }).then(
    (response) => Option.some(response),
    () => Option.none<Response>(),
  );
  if (Option.isNone(maybeResponse)) return { status: "pending", extraMs: 0 };
  const response = maybeResponse.value;
  if (saysNothingYet(response)) {
    const maybeSeconds = Option.filter(Option.map(Option.fromNullOr(response.headers.get("retry-after")), Number), Number.isSafeInteger);
    return {
      status: "pending",
      extraMs: Option.match(maybeSeconds, { onNone: () => 0, onSome: (seconds) => Math.max(0, Math.min(seconds, 60) * 1000 - POLL_MS) }),
    };
  }
  if (!response.ok) return { status: "expired" };
  const maybeToken = await tokenIn(response, (token) => token.length >= 16 && token.length <= 4096 && !/\s/.test(token));
  return Option.match(maybeToken, {
    onNone: () => ({ status: "expired" }),
    onSome: (token) => ({ status: "connected", token, expiresAt: startedAt + SESSION_MS }),
  });
}

/** The same session logout used by npm CLI. Never put the request or response body in an error. */
export async function endWebSession(token: string, registryUrl: string): Promise<boolean> {
  const url = new URL(`/-/user/token/${encodeURIComponent(token)}`, registry(registryUrl));
  const response = await fetch(url, {
    method: "DELETE",
    redirect: "manual",
    signal: AbortSignal.timeout(20_000),
    headers: { authorization: `Bearer ${token}` },
  });
  return response.ok || response.status === 401 || response.status === 404;
}

/** npm's page for approving a write, and the registry's address that says how that went. */
export interface WebApproval {
  readonly page: string;
  readonly poll: string;
}

/** npm's web OTP flow uses a separate approval page and result endpoint. None when either is somewhere this connector doesn't go. */
export function webApprovalOf(pageUrl: string, resultUrl: string, registryUrl: string): Option.Option<WebApproval> {
  const base = registry(registryUrl);
  const loopback = base.protocol === "http:" && base.hostname === "127.0.0.1";
  const maybePage = Option.orElse(addressOn(pageUrl, NPM_LOGIN_ORIGIN, "/"), () => (loopback ? addressOn(pageUrl, base.origin, "/") : Option.none()));
  return Option.map(Option.all({ page: maybePage, poll: addressOn(resultUrl, base.origin, "/-/") }), ({ page, poll }) => ({
    page: page.href,
    poll: poll.href,
  }));
}

export async function pollWebApproval(poll: string, registryUrl: string): Promise<WebApprovalAnswer> {
  const maybeUrl = addressOn(poll, registry(registryUrl).origin, "/-/");
  if (Option.isNone(maybeUrl)) return { status: "expired" };
  const response = await fetch(maybeUrl.value, { redirect: "manual", signal: AbortSignal.timeout(20_000), headers: { accept: "application/json" } });
  if (saysNothingYet(response)) return { status: "pending" };
  if (response.status !== 200) return { status: "expired" };
  return Option.match(await tokenIn(response, (token) => /^[\x21-\x7e]{1,4096}$/.test(token)), {
    onNone: () => ({ status: "expired" }),
    onSome: (otp) => ({ status: "approved", otp }),
  });
}
