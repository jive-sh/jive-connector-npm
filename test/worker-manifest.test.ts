import { describe, expect, test } from "bun:test";
import { Array as Arr, Option } from "effect";
import * as clientExports from "../src/client/index";
import { GITHUB_ACTIONS_ISSUER, GITHUB_ACTIONS_JWKS_URL } from "../src/component/npm/githubIdToken";
import { NPM_LOGIN_ORIGIN } from "../src/component/npm/webLogin";
import { npmIdentity } from "../src/identity";
import { NPM_RP_ID } from "../src/npmSecurityKey";
import { NPM_AUDIENCE } from "../src/oidc";
import {
  GITHUB_ACTIONS_OIDC_HOST,
  MAX_WORKER_ALLOWED_HOSTS,
  NPM_ALLOWED_HOSTS,
  NPM_REGISTRY_HOST,
  NPM_WEB_HOST,
  NPM_WORKER_COMPATIBILITY_DATE,
  NPM_WORKER_MANIFEST,
  isAllowedNpmHost,
  isAllowedNpmUrl,
  isSafePublicHostname,
  isValidAllowedHost,
  matchesAllowedHost,
} from "../src/worker-manifest";

const FORBIDDEN_MANIFEST_KEYS = ["bindings", "scriptName", "entrypoint", "readinessPath", "additionalModules"] as const;
const IMPORT_SPECIFIER_PATTERN = /(?:from\s+|import\s*\(\s*|import\s+)["']([^"']+)["']/g;
const COMMENT_PATTERN = /\/\*[\s\S]*?\*\/|\/\/[^\n]*/g;

const stripComments = (source: string): string => source.replaceAll(COMMENT_PATTERN, "");

const importSpecifiersOf = (source: string): ReadonlyArray<string> => {
  const specifiers: Array<string> = [];
  for (const match of stripComments(source).matchAll(IMPORT_SPECIFIER_PATTERN)) {
    const maybeSpecifier = Arr.get(match, 1);
    if (Option.isSome(maybeSpecifier)) specifiers.push(maybeSpecifier.value);
  }
  return specifiers;
};

describe("NPM_WORKER_MANIFEST", () => {
  test("declares the zero-binding Dynamic Worker manifest with exact npm and GitHub Actions OIDC hosts and no forbidden keys", () => {
    expect(NPM_REGISTRY_HOST).toBe("registry.npmjs.org");
    expect(NPM_WEB_HOST).toBe("www.npmjs.com");
    expect(GITHUB_ACTIONS_OIDC_HOST).toBe("token.actions.githubusercontent.com");
    expect(NPM_WORKER_COMPATIBILITY_DATE).toBe("2026-04-01");
    expect(NPM_ALLOWED_HOSTS).toEqual(["registry.npmjs.org", "www.npmjs.com", "token.actions.githubusercontent.com"]);
    expect(NPM_WORKER_MANIFEST).toEqual({
      connector: npmIdentity.system,
      mainModule: "dist/worker.mjs",
      compatibilityDate: "2026-04-01",
      allowedHosts: ["registry.npmjs.org", "www.npmjs.com", "token.actions.githubusercontent.com"],
      allowDynamicConnectionHost: false,
    });
    expect(NPM_WORKER_MANIFEST.compatibilityDate).toMatch(/^\d{4}-\d{2}-\d{2}$/);
    expect(Object.keys(NPM_WORKER_MANIFEST).sort()).toEqual(["allowDynamicConnectionHost", "allowedHosts", "compatibilityDate", "connector", "mainModule"]);
    for (const forbidden of FORBIDDEN_MANIFEST_KEYS) {
      expect(Object.hasOwn(NPM_WORKER_MANIFEST, forbidden)).toBe(false);
    }

    // Re-exported cleanly from src/client/index.ts.
    expect(clientExports.NPM_WORKER_MANIFEST).toEqual(NPM_WORKER_MANIFEST);
    expect(clientExports.NPM_ALLOWED_HOSTS).toEqual(NPM_ALLOWED_HOSTS);
    expect(clientExports.isAllowedNpmHost).toBe(isAllowedNpmHost);
    expect(clientExports.isAllowedNpmUrl).toBe(isAllowedNpmUrl);
  });

  test("covers every upstream host called by the npm connector and rejects UI-only, non-allowlisted, or unsafe hosts", async () => {
    const hosts = NPM_WORKER_MANIFEST.allowedHosts;
    expect(hosts.length).toBe(3);
    expect(hosts.length).toBeLessThanOrEqual(MAX_WORKER_ALLOWED_HOSTS);
    expect(new Set(hosts).size).toBe(hosts.length);
    for (const host of hosts) {
      expect(isSafePublicHostname(host)).toBe(true);
      expect(isValidAllowedHost(host)).toBe(true);
      expect(host.includes("*")).toBe(false);
      expect(isAllowedNpmHost(host)).toBe(true);
    }

    // Exact parity with every production upstream endpoint referenced across src/ and src/component/.
    const registryUrlSource = await Bun.file(new URL("../src/component/npm/registryUrl.ts", import.meta.url)).text();
    expect(registryUrlSource).toContain(`"https://${NPM_REGISTRY_HOST}"`);
    expect(NPM_AUDIENCE).toBe(`npm:${NPM_REGISTRY_HOST}`);
    expect(NPM_RP_ID).toBe(NPM_WEB_HOST);
    expect(npmIdentity.passkeySites).toEqual([NPM_WEB_HOST]);

    const upstreamUrls = [
      `https://${NPM_REGISTRY_HOST}/-/v1/login`,
      NPM_LOGIN_ORIGIN,
      `https://${NPM_RP_ID}/auth/cli/1`,
      GITHUB_ACTIONS_JWKS_URL,
      GITHUB_ACTIONS_ISSUER,
    ] as const;
    for (const url of upstreamUrls) {
      expect(isAllowedNpmHost(new URL(url).hostname)).toBe(true);
      expect(isAllowedNpmUrl(url)).toBe(true);
    }

    // Bare npmjs.com (UI signInHost) and other non-allowlisted public hosts are rejected.
    for (const nonAllowedPublic of [
      npmIdentity.signIn.declaration.signInHost,
      "docs.npmjs.com",
      "api.npmjs.org",
      "sub.registry.npmjs.org",
      "github.com",
      "api.github.com",
      "evil.example.com",
    ]) {
      expect(isSafePublicHostname(nonAllowedPublic)).toBe(true);
      expect(isAllowedNpmHost(nonAllowedPublic)).toBe(false);
      expect(isAllowedNpmUrl(`https://${nonAllowedPublic}/`)).toBe(false);
    }

    // Malformed, wildcard, uppercase, IP, loopback, private-suffix, and authority-smuggling inputs are rejected.
    for (const invalidHost of [
      "",
      " ",
      "REGISTRY.NPMJS.ORG",
      "WWW.NPMJS.COM",
      "TOKEN.ACTIONS.GITHUBUSERCONTENT.COM",
      "*",
      "*.npmjs.org",
      "*.npmjs.com",
      "*.githubusercontent.com",
      "*.org",
      "localhost",
      "registry.localhost",
      "npm.internal",
      "npm.local",
      "npm.home.arpa",
      "npm.localdomain",
      "127.0.0.1",
      "169.254.169.254",
      "10.0.0.1",
      "0x7f000001",
      "2130706433",
      "::1",
      "[::1]",
      "https://registry.npmjs.org",
      "registry.npmjs.org:443",
      "registry.npmjs.org/-/v1/login",
      "user@registry.npmjs.org",
      "www.npmjs.com\r\n",
      "-registry.npmjs.org",
      "registry..npmjs.org",
    ]) {
      expect(isSafePublicHostname(invalidHost)).toBe(false);
      expect(isAllowedNpmHost(invalidHost)).toBe(false);
    }

    for (const rejectedUrl of [
      "",
      "not-a-url",
      "http://registry.npmjs.org/-/v1/login",
      "http://127.0.0.1:4873/-/v1/login",
      "https://registry.npmjs.org:8443/-/v1/login",
      "https://user@registry.npmjs.org/-/v1/login",
      "https://user:pass@www.npmjs.com/auth/cli/1",
      "https://@token.actions.githubusercontent.com/.well-known/jwks",
      " https://registry.npmjs.org/-/v1/login",
      "https://registry.npmjs.org/-/v1/login\n",
    ]) {
      expect(isAllowedNpmUrl(rejectedUrl)).toBe(false);
    }
  });

  test("validates single-level wildcard matching rules consistently with globalOutbound", () => {
    expect(isValidAllowedHost("*.npmjs.org")).toBe(true);
    expect(matchesAllowedHost("*.npmjs.org", "registry.npmjs.org")).toBe(true);
    expect(matchesAllowedHost("*.npmjs.org", "sub.registry.npmjs.org")).toBe(false);
    expect(matchesAllowedHost("*.npmjs.org", "npmjs.org")).toBe(false);

    for (const badPattern of ["*", "*.org", "*.*.npmjs.org", "a.*.npmjs.org", "*.localhost", "*.127.0.0.1", "https://registry.npmjs.org"]) {
      expect(isValidAllowedHost(badPattern)).toBe(false);
      expect(matchesAllowedHost(badPattern, "registry.npmjs.org")).toBe(false);
    }
  });

  test("keeps src/worker-manifest.ts and its transitive runtime-neutral imports free of convex/*, _generated/*, and process.env", async () => {
    for (const pureModulePath of ["../src/worker-manifest.ts", "../src/identity.ts", "../src/npmSecurityKey.ts", "../src/oidc.ts"] as const) {
      const source = await Bun.file(new URL(pureModulePath, import.meta.url)).text();
      const specifiers = importSpecifiersOf(source);
      for (const specifier of specifiers) {
        expect(specifier === "convex" || specifier.startsWith("convex/")).toBe(false);
        expect(specifier.includes("_generated")).toBe(false);
      }
      expect(stripComments(source).includes("process.env")).toBe(false);
    }
  });
});
