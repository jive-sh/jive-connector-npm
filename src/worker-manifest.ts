import { Array as Arr, Option } from "effect";
import { npmIdentity } from "./identity";
import { NPM_RP_ID } from "./npmSecurityKey";

/** npm Registry API upstream hostname (`https://registry.npmjs.org`). */
export const NPM_REGISTRY_HOST = "registry.npmjs.org";

/** npm web security-key / WebAuthn approval upstream hostname (`https://www.npmjs.com`). */
export const NPM_WEB_HOST: typeof NPM_RP_ID = NPM_RP_ID;

/** GitHub Actions OIDC JWKS upstream hostname (`https://token.actions.githubusercontent.com/.well-known/jwks`). */
export const GITHUB_ACTIONS_OIDC_HOST = "token.actions.githubusercontent.com";

/** Cloudflare Workers runtime compatibility date targeted by the npm Dynamic Worker bundle. */
export const NPM_WORKER_COMPATIBILITY_DATE = "2026-04-01";

/** Maximum number of entries permitted in `jive.connector.worker.allowedHosts`. */
export const MAX_WORKER_ALLOWED_HOSTS = 64;

/**
 * Static upstream egress allowlist for the npm Dynamic Worker (`globalOutbound`).
 *
 * Strictly zero `convex/*` imports and zero bindings:
 * - `registry.npmjs.org`: npm registry REST & web-login API (`/-/v1/login`, `/-/user/token/...`, `/-/npm/v1/tokens/...`,
 *   `/-/org/.../user`, `/-/package/.../collaborators`, `/-/package/.../trust`, `/-/npm/v1/oidc/token/exchange/...`, package reads/writes).
 * - `www.npmjs.com`: npm security-key ceremony page GET and WebAuthn assertion form POST (`approveNpmSecurityKey`, `redirect: "manual"`).
 * - `token.actions.githubusercontent.com`: GitHub Actions OIDC JWKS verification (`/.well-known/jwks` via `jose` `createRemoteJWKSet`).
 *
 * Bare `npmjs.com` (`npmIdentity.signIn.declaration.signInHost`) is intentionally omitted because it is a browser UI display
 * host only and is never fetched by the connector. Every upstream host is fixed, so `allowDynamicConnectionHost` is strictly `false`.
 */
export const NPM_ALLOWED_HOSTS = [NPM_REGISTRY_HOST, NPM_WEB_HOST, GITHUB_ACTIONS_OIDC_HOST] as const;

/**
 * Zero-binding Cloudflare Dynamic Worker (`env.LOADER`) bundle manifest matching `jive-abstract-connector`'s
 * `WorkerBundleManifestSchema` (`jive.connector.worker`).
 */
export interface NpmWorkerManifest {
  readonly connector: "npm";
  readonly mainModule: "dist/worker.mjs";
  readonly compatibilityDate: string;
  readonly allowedHosts: readonly [string, string, string];
  readonly allowDynamicConnectionHost: false;
}

/** Declarative Cloudflare Dynamic Worker manifest for `jive-connector-npm`. */
export const NPM_WORKER_MANIFEST = {
  connector: npmIdentity.system,
  mainModule: "dist/worker.mjs",
  compatibilityDate: NPM_WORKER_COMPATIBILITY_DATE,
  allowedHosts: NPM_ALLOWED_HOSTS,
  allowDynamicConnectionHost: false,
} as const satisfies NpmWorkerManifest;

const MAX_HOSTNAME_LENGTH = 253;
const HOST_LABEL_PATTERN = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const HOST_TLD_PATTERN = /^(?:[a-z]{2,}|xn--[a-z0-9-]{1,59}[a-z0-9])$/;
const NUMERIC_LABEL_PATTERN = /^[0-9]+$/;
const HEX_NUMERIC_LABEL_PATTERN = /^0x[0-9a-f]+$/;
const CONTROL_OR_WHITESPACE_PATTERN = /[\s\p{Cc}]/u;

const FORBIDDEN_HOST_SUFFIXES = [".localhost", ".local", ".internal", ".home.arpa", ".localdomain", ".invalid", ".intranet", ".lan", ".corp", ".arpa"] as const;

function hasForbiddenHostSuffix(hostname: string): boolean {
  return FORBIDDEN_HOST_SUFFIXES.some((suffix) => hostname.endsWith(suffix));
}

function rawAuthorityHasUserinfo(rawUrl: string): boolean {
  const schemeSeparatorIndex = rawUrl.indexOf("://");
  if (schemeSeparatorIndex < 0) return false;
  const afterScheme = rawUrl.slice(schemeSeparatorIndex + 3);
  let authorityEnd = afterScheme.length;
  for (let index = 0; index < afterScheme.length; index += 1) {
    const ch = afterScheme.charAt(index);
    if (ch === "/" || ch === "?" || ch === "#" || ch === "\\") {
      authorityEnd = index;
      break;
    }
  }
  return afterScheme.slice(0, authorityEnd).includes("@");
}

/**
 * Whether `hostname` is a strict lowercase public DNS hostname eligible for `globalOutbound` allowlisting.
 * Rejects wildcards, schemes, paths, ports, userinfo, IPv4/IPv6/numeric/hex literals, single-label hosts, `localhost`,
 * private/link-local/internal suffixes, uppercase, whitespace/control characters, and invalid DNS labels.
 */
export function isSafePublicHostname(hostname: string): boolean {
  if (hostname.length === 0 || hostname.length > MAX_HOSTNAME_LENGTH) return false;
  if (hostname !== hostname.trim() || hostname !== hostname.toLowerCase()) return false;
  if (CONTROL_OR_WHITESPACE_PATTERN.test(hostname)) return false;
  if (hostname.includes(":") || hostname.includes("[") || hostname.includes("]")) return false;
  if (hostname === "localhost" || hasForbiddenHostSuffix(hostname)) return false;
  const labels = hostname.split(".");
  if (labels.length < 2) return false;
  let allNumericLike = true;
  for (const label of labels) {
    if (!HOST_LABEL_PATTERN.test(label)) return false;
    if (!NUMERIC_LABEL_PATTERN.test(label) && !HEX_NUMERIC_LABEL_PATTERN.test(label)) {
      allNumericLike = false;
    }
  }
  if (allNumericLike) return false;
  const maybeTld = Arr.last(labels);
  if (Option.isNone(maybeTld) || !HOST_TLD_PATTERN.test(maybeTld.value)) return false;
  if (!URL.canParse(`https://${hostname}`)) return false;
  const parsed = new URL(`https://${hostname}`);
  return parsed.hostname === hostname && parsed.host === hostname;
}

/**
 * Whether `pattern` is a valid `allowedHosts` entry under the Dynamic Workers contract: either a strict lowercase
 * public DNS hostname (`registry.npmjs.org`) or a single-level wildcard (`*.example.com`). Rejects bare `*`, `*.tld`,
 * multi-level or inline wildcards, IPs, `localhost`, private suffixes, schemes, paths, ports, uppercase, and control chars.
 */
export function isValidAllowedHost(pattern: string): boolean {
  if (pattern.length === 0 || pattern.length > MAX_HOSTNAME_LENGTH) return false;
  if (pattern.startsWith("*.")) {
    return isSafePublicHostname(pattern.slice(2));
  }
  return isSafePublicHostname(pattern);
}

/**
 * Whether a concrete lowercase public `hostname` matches a validated `allowedHosts` `pattern` (exact match or
 * single-level `*.example.com` wildcard matching exactly one DNS label).
 */
export function matchesAllowedHost(pattern: string, hostname: string): boolean {
  if (!isValidAllowedHost(pattern) || !isSafePublicHostname(hostname)) return false;
  if (!pattern.startsWith("*.")) return pattern === hostname;
  const suffix = pattern.slice(1);
  if (!hostname.endsWith(suffix)) return false;
  const prefix = hostname.slice(0, hostname.length - suffix.length);
  return prefix.length > 0 && !prefix.includes(".");
}

/** Whether `hostname` is permitted by npm's declarative Dynamic Worker egress allowlist. */
export function isAllowedNpmHost(hostname: string): boolean {
  return isSafePublicHostname(hostname) && NPM_WORKER_MANIFEST.allowedHosts.some((pattern) => matchesAllowedHost(pattern, hostname));
}

/**
 * Whether `rawUrl` is a strict HTTPS URL targeting one of npm's allowlisted public upstream hosts
 * (no whitespace/control chars, no embedded userinfo, no non-default ports, and an allowlisted lowercase hostname).
 */
export function isAllowedNpmUrl(rawUrl: string): boolean {
  if (rawUrl.length === 0 || rawUrl !== rawUrl.trim() || CONTROL_OR_WHITESPACE_PATTERN.test(rawUrl)) return false;
  if (rawAuthorityHasUserinfo(rawUrl) || !URL.canParse(rawUrl)) return false;
  const parsed = new URL(rawUrl);
  if (parsed.protocol !== "https:" || parsed.port !== "" || parsed.username !== "" || parsed.password !== "") return false;
  return isAllowedNpmHost(parsed.hostname);
}
