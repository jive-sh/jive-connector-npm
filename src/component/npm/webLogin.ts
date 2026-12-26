import { Option } from "effect";
import type { DeviceCodeGrant } from "jive-abstract-connector";
import { NPM_SESSION_MINUTES } from "./credential";

export const NPM_LOGIN_ORIGIN = "https://www.npmjs.com";
const NPM_REGISTRY = "https://registry.npmjs.org";
const LOGIN_WINDOW_MS = 10 * 60 * 1000;
const SESSION_MS = NPM_SESSION_MINUTES * 60 * 1000;
const POLL_MS = 5000;
export type WebLoginAnswer = { status: "pending"; extraMs: number }
  | { status: "expired" }
  | { status: "connected"; token: string; expiresAt: number };

const registry = (registryUrl: string | undefined) => {
  const url = new URL(registryUrl ?? NPM_REGISTRY);
  if ((url.protocol !== "https:" && !(url.protocol === "http:" && url.hostname === "127.0.0.1")) || url.username || url.password) {
    throw new Error("The npm registry URL is unavailable.");
  }
  return url;
};

function queryUrl(value: unknown, origin: string, prefix: string): URL | null {
  if (typeof value !== "string" || value.length > 4096 || !URL.canParse(value)) return null;
  const url = new URL(value);
  return url.origin === origin && url.pathname.startsWith(prefix) && !url.username && !url.password && !url.hash ? url : null;
}

/** An approved npm browser login needs only the link; the registry's separate polling URL stays sealed in the component. */
export async function beginWebLogin(registryUrl?: string): Promise<Option.Option<DeviceCodeGrant>> {
  const startedAt = Date.now();
  const base = registry(registryUrl);
  const response = await fetch(new URL("/-/v1/login", base), {
    method: "POST", redirect: "manual", signal: AbortSignal.timeout(20_000),
    headers: { "content-type": "application/json", "npm-auth-type": "web", accept: "application/json" }, body: "{}",
  });
  if (!response.ok) return Option.none();
  const { loginUrl, doneUrl } = await response.json();
  const browser = queryUrl(loginUrl, NPM_LOGIN_ORIGIN, "/login");
  const poll = queryUrl(doneUrl, base.origin, "/-/");
  if (browser === null || poll === null || browser.href === poll.href) return Option.none();
  return Option.some({
    deviceCode: JSON.stringify({ poll: poll.href, startedAt }), userCode: "", maybeVerificationUrl: Option.none(),
    maybeVerificationUrlComplete: Option.some(browser.href), expiresAt: startedAt + LOGIN_WINDOW_MS, intervalMs: POLL_MS,
  });
}

export async function pollWebLogin(deviceCode: string, registryUrl?: string): Promise<WebLoginAnswer> {
  const { poll, startedAt } = JSON.parse(deviceCode);
  const url = queryUrl(poll, registry(registryUrl).origin, "/-/");
  if (url === null || typeof startedAt !== "number" || !Number.isSafeInteger(startedAt) || startedAt + LOGIN_WINDOW_MS <= Date.now()) {
    return { status: "expired" };
  }
  // A registry outage or rate limit is no answer about the sign-in, so the login keeps waiting until its window closes.
  const response = await fetch(url, { redirect: "manual", signal: AbortSignal.timeout(20_000), headers: { accept: "application/json" } })
    .catch(() => null);
  if (response === null) return { status: "pending", extraMs: 0 };
  if (response.status === 202 || response.status === 429 || response.status >= 500) {
    const seconds = Number(response.headers.get("retry-after"));
    return { status: "pending", extraMs: Number.isSafeInteger(seconds) ? Math.max(0, Math.min(seconds, 60) * 1000 - POLL_MS) : 0 };
  }
  if (!response.ok) return { status: "expired" };
  const { token } = await response.json();
  if (typeof token !== "string" || token.length < 16 || token.length > 4096 || /\s/.test(token)) return { status: "expired" };
  return { status: "connected", token, expiresAt: startedAt + SESSION_MS };
}

/** The same session logout used by npm CLI. Never put the request or response body in an error. */
export async function endWebSession(token: string, registryUrl?: string): Promise<boolean> {
  const url = new URL(`/-/user/token/${encodeURIComponent(token)}`, registry(registryUrl));
  const response = await fetch(url, {
    method: "DELETE", redirect: "manual", signal: AbortSignal.timeout(20_000), headers: { authorization: `Bearer ${token}` },
  });
  return response.ok || response.status === 401 || response.status === 404;
}

/** npm's web OTP flow uses a separate approval page and result endpoint. */
export function webApproval(pageUrl: string, resultUrl: string, registryUrl?: string) {
  const base = registry(registryUrl);
  const loopback = base.protocol === "http:" && base.hostname === "127.0.0.1";
  const page = queryUrl(pageUrl, NPM_LOGIN_ORIGIN, "/") ?? (loopback ? queryUrl(pageUrl, base.origin, "/") : null);
  const poll = queryUrl(resultUrl, base.origin, "/-/");
  return page === null || poll === null ? null : { page: page.href, poll: poll.href };
}

export async function pollWebApproval(poll: string, registryUrl?: string): Promise<
  { status: "pending" } | { status: "expired" } | { status: "approved"; otp: string }
> {
  const url = queryUrl(poll, registry(registryUrl).origin, "/-/");
  if (url === null) return { status: "expired" };
  const response = await fetch(url, { redirect: "manual", signal: AbortSignal.timeout(20_000), headers: { accept: "application/json" } });
  if (response.status === 202) return { status: "pending" };
  if (response.status !== 200) return { status: "expired" };
  const { token } = await response.json();
  return typeof token === "string" && /^[\x21-\x7e]{1,4096}$/.test(token)
    ? { status: "approved", otp: token }
    : { status: "expired" };
}
