import { Option } from "effect";

export const DEFAULT_NPM_REGISTRY_URL = "https://registry.npmjs.org";

const CONTROL_CHARACTER = /\p{Cc}/u;
const parseUrl = Option.liftThrowable((raw: string) => new URL(raw));
const isLoopbackHost = (hostname: string): boolean => hostname === "127.0.0.1" || hostname === "localhost" || hostname === "[::1]";

/**
 * Validates an explicitly configured npm registry URL, defaulting to `DEFAULT_NPM_REGISTRY_URL` when none is provided.
 * Accepts `https:` URLs (and loopback `http:` URLs for local test registries) without credentials, query strings,
 * fragments, or control characters, and strips trailing slashes.
 */
export const registryUrlOf = (maybeConfiguredUrl: Option.Option<string>): Option.Option<string> =>
  Option.match(maybeConfiguredUrl, {
    onNone: () => Option.some(DEFAULT_NPM_REGISTRY_URL),
    onSome: (raw) => {
      if (raw.length === 0 || raw.trim() !== raw || CONTROL_CHARACTER.test(raw)) return Option.none();
      return Option.map(
        Option.filter(
          parseUrl(raw),
          (url) =>
            (url.protocol === "https:" || (url.protocol === "http:" && isLoopbackHost(url.hostname))) &&
            url.username === "" &&
            url.password === "" &&
            url.search === "" &&
            url.hash === "",
        ),
        (url) => url.href.replace(/\/+$/, ""),
      );
    },
  });
