import { Array as Arr, Effect, Equal, Formatter, Layer, Option, Predicate, Record, Schema, pipe } from "effect";
import { FetchHttpClient, Headers, HttpClient, HttpClientRequest } from "effect/http";
import type { Account, TrustedPublisher, TrustedPublisherClaims } from "../validators";
import {
  NpmRegistry,
  registryFailure,
  RegistryRequestFailed,
  type AsAccount,
  type ExchangeAnswer,
  type INpmRegistry,
  type PackageAccess,
  type SecondFactorRequired,
  type Unpublished,
  type WriteAnswer,
  type WriteAsAccount,
} from "./interface";
import { isPackageName, repositoryNameOf } from "./names";
import { packTarball, toBase64 } from "./tarball";

/**
 * Wire formats and endpoints are npm's, read from its source, since npm documents no HTTP API for publishing or
 * trusted publishers: `libnpmpublish` (publish, and unpublish's read and DELETE), `lib/commands/trust/*.js` (trust,
 * including `revoke`'s DELETE), `lib/utils/get-identity.js` (`/-/whoami`), `lib/commands/owner.js` (maintainers), and
 * the 401 body `{ authUrl, doneUrl }` (the page where the account's security key is used).
 */

/** What `npm trust github --allow-publish` grants. */
const PUBLISH_PERMISSION = "createPackage";

/**
 * Why npm answers 403 to a trusted-publisher call with a token it accepts elsewhere: its trust endpoints refuse a
 * granular access token that bypasses two-factor authentication, which is what a CI's long-lived token is
 * (https://docs.npmjs.com/cli/v11/commands/npm-trust/#prerequisites). Only a person's npm sign-in can set the publisher up.
 */
const TRUST_REFUSED_TOKEN =
  "npm answered 403 to the connection's token. npm's trusted-publisher calls refuse a granular access token that bypasses two-factor authentication " +
  "(https://docs.npmjs.com/cli/v11/commands/npm-trust/#prerequisites). An organization owner sets up this package's trusted publisher once " +
  'with "Set up trusted publishing" on the npm connector in Jive\'s Connectors page, then deploys again';

const TrustConfigs = Schema.fromJsonString(
  Schema.Array(
    Schema.Struct({
      id: Schema.String,
      type: Schema.String,
      permissions: Schema.OptionFromOptionalKey(Schema.Array(Schema.String)),
      claims: Schema.Struct({
        repository: Schema.OptionFromOptionalKey(Schema.String),
        workflow_ref: Schema.OptionFromOptionalKey(Schema.Struct({ file: Schema.String })),
        environment: Schema.OptionFromOptionalKey(Schema.String),
      }),
    }),
  ),
);

/**
 * The parts of the full package document this module reads. A version published through trusted publishing
 * names the configuration that published it in `_npmUser.trustedPublisher.oidcConfigId` (seen on
 * effective-modules' packument, 2026-10-26). That this id is the one the trust API lists is my inference: npm
 * documents neither field.
 */
const Packument = Schema.fromJsonString(
  Schema.Struct({
    maintainers: Schema.OptionFromOptionalKey(Schema.Array(Schema.Struct({ name: Schema.String }))),
    versions: Schema.OptionFromOptionalKey(
      Schema.Record(
        Schema.String,
        Schema.Struct({
          _npmUser: Schema.OptionFromOptionalKey(
            Schema.Struct({
              trustedPublisher: Schema.OptionFromOptionalKey(Schema.Struct({ oidcConfigId: Schema.OptionFromOptionalKey(Schema.String) })),
            }),
          ),
        }),
      ),
    ),
  }),
);
type Packument = typeof Packument.Type;

/** npm answers each package's access by name: `public` or `private`. */
const PackageVisibility = Schema.fromJsonString(Schema.Record(Schema.String, Schema.String));

/** The organization's packages, by name; what each maps to isn't used. */
const PackageNames = Schema.fromJsonString(Schema.Record(Schema.String, Schema.Unknown));

const Whoami = Schema.fromJsonString(Schema.Struct({ username: Schema.String }));

/**
 * The answer to an exchange (https://api-docs.npmjs.com/#tag/OIDC/operation/exchangeOidcToken). `token` is redacted in
 * every error: a decode that fails says which field is wrong, never its value.
 */
const ExchangedToken = Schema.fromJsonString(
  Schema.Struct({
    token_type: Schema.Literal("oidc"),
    token: Schema.NonEmptyString,
    expires: Schema.String,
  }),
);

/**
 * The statuses npm's docs give for an exchange it won't make: the package doesn't exist, or no publisher of it trusts
 * this job's claims. Anything else (npm being down, a request it can't read) is a failure, not an answer.
 */
const NO_PUBLISHER_STATUSES: ReadonlyArray<number> = [401, 404];

/** The primary document carries the revision for PUT and DELETE. An unpublished stub can still have a revision. */
const WriteDocument = Schema.Struct({
  _rev: Schema.NonEmptyString,
  versions: Schema.optionalKey(Schema.Record(Schema.String, Schema.Unknown)),
  time: Schema.optionalKey(Schema.Struct({ unpublished: Schema.optionalKey(Schema.NullOr(Schema.Struct({}))) })),
});
const isWriteDocument = Schema.is(WriteDocument);

function unpublishedBefore(document: typeof WriteDocument.Type): boolean {
  const hasVersion = Option.exists(Option.fromUndefinedOr(document.versions), (versions) => !Record.isEmptyRecord(versions));
  return !hasVersion && Option.exists(Option.fromUndefinedOr(document.time), (time) => Option.isSome(Option.fromNullishOr(time.unpublished)));
}

const Release = Schema.Struct({ name: Schema.String, version: Schema.NonEmptyString, deprecated: Schema.optionalKey(Schema.String) });
const DeprecationDocument = Schema.Struct({ name: Schema.String, _id: Schema.optionalKey(Schema.String), versions: Schema.Record(Schema.String, Release) });
const isDeprecationDocument = Schema.is(DeprecationDocument);

/** A registry error's text, where npm-registry-fetch reads it for the message npm's CLI prints: `error`, then `message`. */
const RegistryError = Schema.fromJsonString(
  Schema.Struct({ error: Schema.OptionFromOptionalKey(Schema.String), message: Schema.OptionFromOptionalKey(Schema.String) }),
);

/** npm's error text in a JSON answer, `error` before `message`; none when the answer names neither. */
function registryErrorTextOf(answer: RegistryAnswer): Option.Option<string> {
  return pipe(
    Schema.decodeUnknownOption(RegistryError)(answer.text),
    Option.flatMap(({ error, message }) => Option.orElse(error, () => message)),
  );
}

const AnyJson = Schema.fromJsonString(Schema.Unknown);
/** The most of npm's own words a failure repeats: enough for its sentence, never a whole page. */
const MOST_QUOTED_CHARACTERS = 300;

/**
 * npm's own words for an answer it refused with, read from the body alone, never a header: the `error` or `message` of a
 * JSON answer, or the whole body when it isn't JSON. Runs of whitespace, control and invisible formatting characters
 * become one space, and words past MOST_QUOTED_CHARACTERS are cut. None when the body holds no words, or is JSON that
 * names neither field.
 */
function npmWordsOf(answer: RegistryAnswer): Option.Option<string> {
  const isJson = Option.isSome(Schema.decodeUnknownOption(AnyJson)(answer.text));
  return pipe(
    isJson ? registryErrorTextOf(answer) : Option.some(answer.text),
    Option.map((text) => text.replace(/[\s\p{Cc}\p{Cf}]+/gu, " ").trim()),
    Option.filter((text) => text !== ""),
    Option.map((text) => {
      const characters = Array.from(text);
      return characters.length > MOST_QUOTED_CHARACTERS ? `${characters.slice(0, MOST_QUOTED_CHARACTERS).join("")}…` : text;
    }),
  );
}

/**
 * How npm refuses an unpublish its policy doesn't allow: E405 whose error reads "You can no longer unpublish this
 * package.\nFailed criteria:\nhas dependent packages in the registry, has too many downloads\n\nPlease deprecate it
 * instead: ..." (https://github.com/npm/feedback/discussions/785#discussioncomment-4783088, 2023), and E400 with no
 * criteria before 2020 (https://github.com/npm/npm/issues/18505). Require both a known status and the policy sentence.
 */
const POLICY_REFUSAL = /^You can no longer unpublish this package(?:$|\r?\n|\.(?:\s|$))/;
const FAILED_CRITERIA = "Failed criteria:";
/** npm names each failed condition in a short phrase; nothing else in the answer is passed on. */
const CRITERION = /^[\x20-\x7e]{1,200}$/;
const MOST_CRITERIA = 10;

/** npm's page for using the account's security key, which it answers a write with. */
const SecurityKeyPage = Schema.fromJsonString(Schema.Struct({ authUrl: Schema.String, doneUrl: Schema.String }));

/** Who may read a package as npm's publish takes it: null for a package without a scope, which is always public. */
const encodeAccess = Schema.encodeSync(Schema.Struct({ access: Schema.OptionFromNullOr(Schema.Literals(["public", "restricted"])) }));

/** The conditions npm names as failed when its unpublish policy keeps the package; none when the answer is anything else. */
function policyRefusal(answer: RegistryAnswer): Option.Option<ReadonlyArray<string>> {
  if (answer.status !== 400 && answer.status !== 405) return Option.none();
  return pipe(
    registryErrorTextOf(answer),
    Option.filter((text) => POLICY_REFUSAL.test(text.trim())),
    Option.map((text) => {
      const start = text.indexOf(FAILED_CRITERIA);
      if (start < 0) return [];
      // The criteria run to the first blank line, separated by commas.
      const [listed = ""] = text.slice(start + FAILED_CRITERIA.length).split(/\r?\n\s*\r?\n/);
      return listed
        .split(/[,\r\n]/)
        .map((criterion) => criterion.trim())
        .filter((criterion) => CRITERION.test(criterion))
        .slice(0, MOST_CRITERIA);
    }),
  );
}

/** One registry response, its body read once, so reading the security-key page doesn't consume it. */
interface RegistryAnswer {
  readonly status: number;
  readonly headers: Headers.Headers;
  readonly text: string;
}

/** An error body can echo authentication headers, even in a failed policy criterion. */
function echoesCredentials(answer: RegistryAnswer, input: WriteAsAccount): boolean {
  const text = Option.getOrElse(registryErrorTextOf(answer), () => answer.text);
  return text.includes(input.account.token) || Option.exists(input.maybeOtp, (otp) => text.includes(otp));
}

/**
 * Whether npm said the token it was sent is no longer valid: HTTP 401 (https://api-docs.npmjs.com/, "the token is
 * invalid") that asks for no second factor and refuses no address. npm's own client tells those three apart by the
 * `www-authenticate` header and the words "one-time pass":
 * https://github.com/npm/npm-registry-fetch/blob/main/lib/check-response.js
 */
function refusesToken(answer: RegistryAnswer): boolean {
  if (answer.status !== 401 || Option.isSome(securityKeyPage(answer)) || /one-time pass/i.test(answer.text)) return false;
  return !Option.exists(Headers.get(answer.headers, "www-authenticate"), (header) => {
    const challenges = header.toLowerCase().split(/,\s*/);
    return challenges.includes("otp") || challenges.includes("ipaddress");
  });
}

/** `@scope/name` → `@scope%2fname`, as npm-package-arg's `escapedName`, with every part encoded. */
function escapedName(packageName: string): string {
  return packageName
    .split("/")
    .map((part) => (part.startsWith("@") ? `@${encodeURIComponent(part.slice(1))}` : encodeURIComponent(part)))
    .join("%2f");
}

function succeeded(answer: RegistryAnswer): boolean {
  return answer.status >= 200 && answer.status < 300;
}

/**
 * npm's page for using the account's security key: a 401 whose body is `{ authUrl, doneUrl }`, the same body
 * `@jive-sh/sk-demo` reads. `authUrl` is the page. This does not look for a one-time password.
 */
const securityKeyPage = (answer: RegistryAnswer): Option.Option<typeof SecurityKeyPage.Type> =>
  answer.status === 401 ? Schema.decodeUnknownOption(SecurityKeyPage)(answer.text) : Option.none();

/** The field names across the configurations in a trust-list body, sorted; none when it is not a JSON array. */
function trustConfigFieldNames(text: string): ReadonlyArray<string> {
  const maybeConfigs = Schema.decodeUnknownOption(Schema.fromJsonString(Schema.Array(Schema.Unknown)))(text);
  const configs = Option.getOrElse(maybeConfigs, () => []);
  return [...new Set(configs.flatMap((config) => (Predicate.isObject(config) ? Object.keys(config) : [])))].sort();
}

class NpmRegistryImpl implements INpmRegistry {
  constructor(
    private readonly client: HttpClient.HttpClient,
    /** e.g. "https://registry.npmjs.org", without a trailing slash. */
    private readonly registryUrl: string,
  ) {}

  *deprecate(
    input: WriteAsAccount & { readonly message: string },
  ): Effect.fn.Return<WriteAnswer<"deprecated" | "alreadyDeprecated" | "missing">, RegistryRequestFailed> {
    const operation = `deprecate ${input.packageName}`;
    // npm interprets an empty message as a request to undo deprecation.
    if (input.message.trim() === "") return yield* registryFailure(operation, "a deprecation message is required");
    const url = yield* this.packageUrl(operation, input.packageName);
    const read = yield* this.readForWrite({ operation, url, input });
    if (read.status === "secondFactorRequired") return read;
    const maybePackage = read.value;
    if (Option.isNone(maybePackage)) return { status: "done", value: "missing" };

    const document = maybePackage.value;
    if (!isDeprecationDocument(document) || document.name !== input.packageName || ("_id" in document && document._id !== input.packageName))
      return yield* registryFailure(operation, "npm did not return the requested package");
    const current = document.versions;
    const releases = Object.entries(current);
    if (releases.length === 0 || releases.some(([version, release]) => release.name !== input.packageName || release.version !== version))
      return yield* registryFailure(operation, "npm returned inconsistent releases");
    // Keep existing notices, including release-specific migration instructions.
    const needsNotice = (release: typeof Release.Type) => Option.getOrElse(Option.fromUndefinedOr(release.deprecated), () => "").trim() === "";
    if (!releases.some(([, release]) => needsNotice(release))) return { status: "done", value: "alreadyDeprecated" };
    const versions = Record.map(current, (release) => (needsNotice(release) ? { ...release, deprecated: input.message } : release));
    const writing = `${operation} (PUT of its revision)`;
    const request = yield* pipe(
      HttpClientRequest.bodyJson(HttpClientRequest.put(url), { ...document, versions }),
      Effect.mapError(() => registryFailure(writing, "could not encode the package document")),
    );
    const written = yield* this.sendWrite(writing, request, input);
    if (written.status === "secondFactorRequired") return written;
    if (written.value.status === 404) return { status: "done", value: "missing" };
    if (!succeeded(written.value)) return yield* registryFailure(writing, `it answered ${written.value.status}`);
    return { status: "done", value: "deprecated" };
  }

  *unpublish(input: WriteAsAccount): Effect.fn.Return<WriteAnswer<Unpublished>, RegistryRequestFailed> {
    const operation = `unpublish ${input.packageName}`;
    const url = yield* this.packageUrl(operation, input.packageName);
    const read = yield* this.readForWrite({ operation, url, input });
    if (read.status === "secondFactorRequired") return read;
    const maybePackage = read.value;
    if (Option.isNone(maybePackage)) return { status: "done", value: { status: "missing" } };
    const deleting = `${operation} (DELETE of its revision)`;
    const deleted = yield* this.sendWrite(deleting, HttpClientRequest.delete(`${url}/-rev/${encodeURIComponent(maybePackage.value._rev)}`), input);
    if (deleted.status === "secondFactorRequired") return deleted;
    if (succeeded(deleted.value)) return { status: "done", value: { status: "unpublished" } };
    // Gone since the read: npm's CLI takes a 404 as unpublished too.
    if (deleted.value.status === 404) return { status: "done", value: { status: "missing" } };
    const echoed = echoesCredentials(deleted.value, input);
    const maybeCriteria = policyRefusal(deleted.value);
    if (Option.isSome(maybeCriteria)) return { status: "done", value: { status: "refusedByPolicy", criteria: echoed ? [] : maybeCriteria.value } };
    if (echoed) return yield* registryFailure(deleting, `it answered ${deleted.value.status}`);
    return yield* this.unexpected(deleting, deleted.value);
  }

  private *readForWrite(request: {
    readonly operation: string;
    readonly url: string;
    readonly input: WriteAsAccount;
  }): Effect.fn.Return<WriteAnswer<Option.Option<typeof WriteDocument.Type>>, RegistryRequestFailed> {
    const { operation, url, input } = request;
    const reading = `${operation} (GET ?write=true, reading its revision)`;
    const read = yield* this.sendWrite(
      reading,
      pipe(HttpClientRequest.get(`${url}?write=true`), HttpClientRequest.setHeader("accept", "application/json")),
      input,
    );
    if (read.status === "secondFactorRequired") return read;
    if (read.value.status === 404) return { status: "done", value: Option.none() };
    if (read.value.status !== 200) {
      if (echoesCredentials(read.value, input)) return yield* registryFailure(reading, `it answered ${read.value.status}`);
      return yield* this.unexpected(reading, read.value);
    }
    // npm expects the full document back. Validate in place so unmodelled fields survive the PUT.
    const maybeDocument = Schema.decodeUnknownOption(AnyJson)(read.value.text);
    if (Option.isNone(maybeDocument) || !isWriteDocument(maybeDocument.value))
      return yield* registryFailure(reading, "unexpected response: invalid package document");
    const document = maybeDocument.value;
    return { status: "done", value: unpublishedBefore(document) ? Option.none() : Option.some(document) };
  }

  *maintainers(packageName: string): Effect.fn.Return<Option.Option<ReadonlyArray<string>>, RegistryRequestFailed> {
    const maybePackument = yield* this.packument(`read the maintainers of ${packageName}`, packageName);
    return Option.map(maybePackument, (packument) => Option.getOrElse(packument.maintainers, () => []).map((maintainer) => maintainer.name));
  }

  *username(account: Account): Effect.fn.Return<string, RegistryRequestFailed> {
    const operation = "find which npm account the token belongs to";
    const answer = yield* this.sendAs(operation, HttpClientRequest.get(`${this.registryUrl}/-/whoami`), account);
    if (answer.status !== 200) return yield* this.unexpected(operation, answer);
    const { username } = yield* this.decode(operation, Whoami, answer);
    return username;
  }

  *publishPlaceholder(
    input: WriteAsAccount & { readonly version: string; readonly description: string; readonly access: PackageAccess },
  ): Effect.fn.Return<WriteAnswer<"published">, RegistryRequestFailed> {
    const { packageName: name, version, description } = input;
    const operation = `publish ${name}@${version}`;
    const manifest = { name, version, description };
    const tarball = yield* packTarball([{ path: "package.json", text: `${Formatter.formatJson(manifest, { space: 2 })}\n` }]);
    // The document libnpmpublish's buildMetadata sends for `npm publish`.
    const tarballName = `${name}-${version}.tgz`;
    const document = {
      _id: name,
      name,
      description,
      "dist-tags": { latest: version },
      versions: {
        [version]: {
          ...manifest,
          _id: `${name}@${version}`,
          dist: { integrity: tarball.integrity, shasum: tarball.shasum, tarball: `${this.registryUrl}/${name}/-/${tarballName}` },
        },
      },
      ...encodeAccess({ access: name.startsWith("@") ? Option.some(input.access) : Option.none() }),
      _attachments: {
        [tarballName]: { content_type: "application/octet-stream", data: toBase64(tarball.bytes), length: tarball.bytes.length },
      },
    };
    const request = HttpClientRequest.bodyJsonUnsafe(HttpClientRequest.put(yield* this.packageUrl(operation, name)), document);
    const answer = yield* this.sendWrite(operation, request, input);
    if (answer.status === "secondFactorRequired") return answer;
    if (!succeeded(answer.value)) return yield* this.unexpected(operation, answer.value);
    return { status: "done", value: "published" };
  }

  *listTrustedPublishers(input: AsAccount): Effect.fn.Return<ReadonlyArray<TrustedPublisher>, RegistryRequestFailed> {
    const operation = `list the trusted publishers of ${input.packageName}`;
    const answer = yield* this.sendAs(operation, HttpClientRequest.get(yield* this.trustUrl(operation, input.packageName)), input.account);
    if (Option.isSome(securityKeyPage(answer))) return yield* registryFailure(operation, "npm asked for its security key to read them");
    if (answer.status !== 200) return yield* this.unexpectedTrustAnswer(operation, answer);
    yield* this.logTrustConfigFields(answer);
    const configs = yield* this.decode(operation, TrustConfigs, answer);
    const published = yield* this.publishingConfigurations(input.packageName);

    return configs.flatMap((config): ReadonlyArray<TrustedPublisher> => {
      const maybeNamed = Option.all({ repository: Option.flatMap(config.claims.repository, repositoryNameOf), workflow: config.claims.workflow_ref });
      if (config.type !== "github" || Option.isNone(maybeNamed)) return [];
      const { repository, workflow } = maybeNamed.value;
      return [
        {
          id: config.id,
          claims: { provider: "github", repository, workflowFile: workflow.file, ...Record.getSomes({ environment: config.claims.environment }) },
          status: published.has(config.id) ? "validated" : "unvalidated",
        },
      ];
    });
  }

  *addTrustedPublisher(input: WriteAsAccount & { readonly claims: TrustedPublisherClaims }): Effect.fn.Return<WriteAnswer<"added">, RegistryRequestFailed> {
    const operation = `add a trusted publisher to ${input.packageName}`;
    const { repository, workflowFile } = input.claims;
    // The body `npm trust github` sends: an array of one configuration.
    const body = [
      {
        type: "github",
        claims: {
          repository: `${repository.owner}/${repository.name}`,
          workflow_ref: { file: workflowFile },
          ...Record.getSomes({ environment: Option.fromUndefinedOr(input.claims.environment) }),
        },
        permissions: [PUBLISH_PERMISSION],
      },
    ];
    const request = HttpClientRequest.bodyJsonUnsafe(HttpClientRequest.post(yield* this.trustUrl(operation, input.packageName)), body);
    const answer = yield* this.sendWrite(operation, request, input);
    if (answer.status === "secondFactorRequired") return answer;
    if (!succeeded(answer.value)) return yield* this.unexpectedTrustAnswer(operation, answer.value);
    return { status: "done", value: "added" };
  }

  *hasTrustedPublisher(input: WriteAsAccount & { readonly claims: TrustedPublisherClaims }): Effect.fn.Return<WriteAnswer<boolean>, RegistryRequestFailed> {
    const operation = `verify the trusted publisher of ${input.packageName}`;
    const request = HttpClientRequest.get(yield* this.trustUrl(operation, input.packageName));
    const answer = yield* this.sendWrite(operation, request, input);
    if (answer.status === "secondFactorRequired") return answer;
    if (answer.value.status !== 200) return yield* this.unexpectedTrustAnswer(operation, answer.value);
    const configs = yield* this.decode(operation, TrustConfigs, answer.value);
    const { repository, workflowFile } = input.claims;
    const maybeEnvironment = Option.fromUndefinedOr(input.claims.environment);
    return {
      status: "done",
      value: configs.some(
        ({ type, claims, permissions }) =>
          type === "github" &&
          Option.exists(claims.repository, (name) => name.toLowerCase() === `${repository.owner}/${repository.name}`.toLowerCase()) &&
          Option.exists(claims.workflow_ref, ({ file }) => file === workflowFile) &&
          Equal.equals(claims.environment, maybeEnvironment) &&
          Option.exists(permissions, (granted) => granted.includes(PUBLISH_PERMISSION)),
      ),
    };
  }

  *removeTrustedPublisher(input: WriteAsAccount & { readonly id: string }): Effect.fn.Return<WriteAnswer<boolean>, RegistryRequestFailed> {
    const operation = `remove trusted publisher ${input.id} from ${input.packageName}`;
    const request = HttpClientRequest.delete(`${yield* this.trustUrl(operation, input.packageName)}/${encodeURIComponent(input.id)}`);
    const answer = yield* this.sendWrite(operation, request, input);
    if (answer.status === "secondFactorRequired") return answer;
    if (answer.value.status === 404) return { status: "done", value: false };
    if (!succeeded(answer.value)) return yield* this.unexpectedTrustAnswer(operation, answer.value);
    return { status: "done", value: true };
  }

  *exchangeIdToken(input: { readonly packageName: string; readonly idToken: string }): Effect.fn.Return<ExchangeAnswer, RegistryRequestFailed> {
    const operation = `exchange the job's ID token for ${input.packageName}`;
    // npm's oidc.js: POST with the ID token as the bearer, and no body.
    const answer = yield* this.send(
      operation,
      pipe(
        HttpClientRequest.post(yield* this.urlOf({ operation, packageName: input.packageName, before: "-/npm/v1/oidc/token/exchange/package/", after: "" })),
        HttpClientRequest.bearerToken(input.idToken),
      ),
    );
    if (NO_PUBLISHER_STATUSES.includes(answer.status)) return { status: "noPublisher", httpStatus: answer.status };
    if (answer.status !== 201 && answer.status !== 200) return yield* registryFailure(operation, `it answered ${answer.status}`);
    const decoded = yield* pipe(
      Schema.decodeUnknownEffect(ExchangedToken)(answer.text),
      // Not the schema's message: it can quote the value it read, which is the token.
      Effect.mapError(() => registryFailure(operation, "it answered without the token npm documents")),
    );
    const expiresAt = Date.parse(decoded.expires);
    if (Number.isNaN(expiresAt)) return yield* registryFailure(operation, "it answered a token with no readable expiry");
    return { status: "exchanged", token: decoded.token, expiresAt };
  }

  *access(input: AsAccount): Effect.fn.Return<PackageAccess, RegistryRequestFailed> {
    const operation = `read the access of ${input.packageName}`;
    const answer = yield* this.sendAs(
      operation,
      HttpClientRequest.get(yield* this.urlOf({ operation, packageName: input.packageName, before: "-/package/", after: "/visibility" })),
      input.account,
    );
    if (answer.status !== 200) return yield* this.unexpected(operation, answer);
    const visibility = yield* this.decode(operation, PackageVisibility, answer);
    return Option.contains(Record.get(visibility, input.packageName), "public") ? "public" : "restricted";
  }

  *setAccess(input: WriteAsAccount & { readonly access: PackageAccess }): Effect.fn.Return<WriteAnswer<"changed">, RegistryRequestFailed> {
    const operation = `set the access of ${input.packageName}`;
    const request = HttpClientRequest.bodyJsonUnsafe(
      HttpClientRequest.post(yield* this.urlOf({ operation, packageName: input.packageName, before: "-/package/", after: "/access" })),
      { access: input.access === "public" ? "public" : "private" },
    );
    const answer = yield* this.sendWrite(operation, request, input);
    if (answer.status === "secondFactorRequired") return answer;
    if (!succeeded(answer.value)) return yield* this.unexpected(operation, answer.value);
    return { status: "done", value: "changed" };
  }

  *packagesOf(input: { readonly organization: string; readonly account: Account }): Effect.fn.Return<ReadonlyArray<string>, RegistryRequestFailed> {
    const operation = `list the packages of the npm organization ${input.organization}`;
    const answer = yield* this.sendAs(
      operation,
      HttpClientRequest.get(`${this.registryUrl}/-/org/${encodeURIComponent(input.organization)}/package`),
      input.account,
    );
    if (answer.status !== 200) return yield* this.unexpected(operation, answer);
    return Object.keys(yield* this.decode(operation, PackageNames, answer)).sort();
  }

  *writablePackagesOf(input: { readonly username: string; readonly account: Account }): Effect.fn.Return<ReadonlyArray<string>, RegistryRequestFailed> {
    const operation = "list the account's packages";
    // libnpmaccess's getPackages for a person: each package's name with the account's permission on it.
    const answer = yield* this.sendAs(
      operation,
      HttpClientRequest.get(`${this.registryUrl}/-/user/${encodeURIComponent(input.username)}/package`),
      input.account,
    );
    if (answer.status !== 200) return yield* this.unexpected(operation, answer);
    const permissions = yield* this.decode(operation, PackageNames, answer);
    return Object.entries(permissions)
      .flatMap(([name, permission]) => (typeof permission === "string" && permission.includes("write") ? [name] : []))
      .sort();
  }

  *askForSecurityKey(input: AsAccount): Effect.fn.Return<WriteAnswer<"notAsked">, RegistryRequestFailed> {
    const operation = `ask npm for the security key of ${input.packageName}`;
    const answer = yield* this.sendWrite(operation, HttpClientRequest.get(yield* this.trustUrl(operation, input.packageName)), {
      ...input,
      maybeOtp: Option.none(),
    });
    if (answer.status === "secondFactorRequired") return answer;
    if (answer.value.status !== 200) return yield* this.unexpectedTrustAnswer(operation, answer.value);
    return { status: "done", value: "notAsked" };
  }

  *organizationExists(input: { readonly organization: string; readonly account: Account }): Effect.fn.Return<boolean, RegistryRequestFailed> {
    const operation = `check whether the npm organization ${input.organization} exists`;
    const answer = yield* this.sendAs(
      operation,
      HttpClientRequest.get(`${this.registryUrl}/-/org/${encodeURIComponent(input.organization)}/user`),
      input.account,
    );
    if (answer.status === 200) return true;
    if (answer.status === 404) return false;
    return yield* this.unexpected(operation, answer);
  }

  /** The token's own path carries it, so nothing the request failed with is repeated: its message could name that path. */
  *endToken(account: Account): Effect.fn.Return<void, RegistryRequestFailed> {
    const operation = "end the npm token";
    const request = this.authenticated(HttpClientRequest.delete(`${this.registryUrl}/-/npm/v1/tokens/token/${encodeURIComponent(account.token)}`), account);
    const answer = yield* pipe(
      Effect.gen(() => this.send(operation, request)),
      Effect.mapError(() => registryFailure(operation, "npm could not be reached")),
    );
    // 401 and 404: npm no longer knows the token, so it is ended already.
    if (succeeded(answer) || answer.status === 401 || answer.status === 404) return;
    return yield* registryFailure(operation, `it answered ${answer.status}`);
  }

  /**
   * A URL of one package. Refuses a name npm gives none, whoever calls: `.` and `..` are read as steps in a path even
   * percent-encoded, so no encoding makes every name safe to put in a URL.
   */
  private *urlOf(input: {
    readonly operation: string;
    readonly packageName: string;
    readonly before: string;
    readonly after: string;
  }): Effect.fn.Return<string, RegistryRequestFailed> {
    const { operation, packageName, before, after } = input;
    if (!isPackageName(packageName)) return yield* registryFailure(operation, "that isn't a name npm gives a package");
    return `${this.registryUrl}/${before}${escapedName(packageName)}${after}`;
  }

  private *packageUrl(operation: string, packageName: string): Effect.fn.Return<string, RegistryRequestFailed> {
    return yield* this.urlOf({ operation, packageName, before: "", after: "" });
  }

  private *trustUrl(operation: string, packageName: string): Effect.fn.Return<string, RegistryRequestFailed> {
    return yield* this.urlOf({ operation, packageName, before: "-/package/", after: "/trust" });
  }

  /** The full package document, or none when the package does not exist. */
  private *packument(operation: string, packageName: string): Effect.fn.Return<Option.Option<Packument>, RegistryRequestFailed> {
    const answer = yield* this.send(
      operation,
      pipe(HttpClientRequest.get(yield* this.packageUrl(operation, packageName)), HttpClientRequest.setHeader("accept", "application/json")),
    );
    if (answer.status === 404) return Option.none();
    if (answer.status !== 200) return yield* this.unexpected(operation, answer);
    return Option.some(yield* this.decode(operation, Packument, answer));
  }

  /** The ids of the trust configurations that published some version of the package. */
  private *publishingConfigurations(packageName: string): Effect.fn.Return<ReadonlySet<string>, RegistryRequestFailed> {
    const maybePackument = yield* this.packument(`read which publishers published ${packageName}`, packageName);
    const versions = Object.values(
      Option.getOrElse(
        Option.flatMap(maybePackument, ({ versions }) => versions),
        () => ({}),
      ),
    );
    return new Set(
      Arr.getSomes(
        versions.map(({ _npmUser }) =>
          pipe(
            _npmUser,
            Option.flatMap(({ trustedPublisher }) => trustedPublisher),
            Option.flatMap(({ oidcConfigId }) => oidcConfigId),
          ),
        ),
      ),
    );
  }

  /**
   * Logs the field names (never values) npm's trust list returns. npm documents none of them, and whether it marks
   * an expired configuration is unverified; the names show it the first time an account lists a real package.
   */
  private *logTrustConfigFields(answer: RegistryAnswer): Effect.fn.Return<void> {
    yield* Effect.log(`npm trust list fields: ${trustConfigFieldNames(answer.text).join(", ")}`);
  }

  /** Authenticates a request as the account. `npm-auth-type: web` is what npm's CLI sends (npm-registry-fetch `getHeaders`). */
  private authenticated(request: HttpClientRequest.HttpClientRequest, account: Account): HttpClientRequest.HttpClientRequest {
    return pipe(HttpClientRequest.bearerToken(request, account.token), HttpClientRequest.setHeader("npm-auth-type", "web"));
  }

  /**
   * Sends an authenticated request, with the one-time result from npm when resuming its web challenge.
   */
  private *sendWrite(
    operation: string,
    request: HttpClientRequest.HttpClientRequest,
    input: WriteAsAccount,
  ): Effect.fn.Return<WriteAnswer<RegistryAnswer>, RegistryRequestFailed> {
    const answer = yield* this.sendAs(operation, HttpClientRequest.setHeaders(request, Record.getSomes({ "npm-otp": input.maybeOtp })), input.account);
    return Option.match(securityKeyPage(answer), {
      onNone: () => ({ status: "done", value: answer }),
      onSome: ({ authUrl, doneUrl }): SecondFactorRequired => ({ status: "secondFactorRequired", pageUrl: authUrl, resultUrl: doneUrl }),
    });
  }

  /** Sends a request as the account. npm refusing the account's token fails it, whatever was asked. */
  private *sendAs(operation: string, request: HttpClientRequest.HttpClientRequest, account: Account): Effect.fn.Return<RegistryAnswer, RegistryRequestFailed> {
    const answer = yield* this.send(operation, this.authenticated(request, account));
    if (refusesToken(answer))
      return yield* new RegistryRequestFailed({ operation, detail: `it answered ${answer.status}: npm no longer accepts the sign-in`, signInExpired: true });
    return answer;
  }

  private *send(operation: string, request: HttpClientRequest.HttpClientRequest): Effect.fn.Return<RegistryAnswer, RegistryRequestFailed> {
    return yield* pipe(
      this.client.execute(request),
      Effect.provideService(FetchHttpClient.RequestInit, { redirect: "manual", signal: AbortSignal.timeout(20_000) }),
      Effect.flatMap((response) => Effect.map(response.text, (text) => ({ status: response.status, headers: response.headers, text }))),
      Effect.mapError(() => registryFailure(operation, "npm could not be reached")),
    );
  }

  private *decode<A>(operation: string, schema: Schema.Codec<A, string>, answer: RegistryAnswer): Effect.fn.Return<A, RegistryRequestFailed> {
    return yield* pipe(
      Schema.decodeUnknownEffect(schema)(answer.text),
      Effect.mapError((e) => registryFailure(operation, `unexpected response: ${e.message}`)),
    );
  }

  private *unexpected(operation: string, answer: RegistryAnswer): Effect.fn.Return<never, RegistryRequestFailed> {
    const said = Option.match(npmWordsOf(answer), { onNone: () => "", onSome: (words) => `, saying "${words}"` });
    return yield* registryFailure(operation, `it answered ${answer.status}${said}`);
  }

  private *unexpectedTrustAnswer(operation: string, answer: RegistryAnswer): Effect.fn.Return<never, RegistryRequestFailed> {
    if (answer.status === 403) return yield* registryFailure(operation, TRUST_REFUSED_TOKEN);
    return yield* this.unexpected(operation, answer);
  }
}

/** The registry at `registryUrl`, over `fetch`, which is all a Convex component's runtime offers. */
export function npmRegistryLayer(registryUrl: string): Layer.Layer<NpmRegistry> {
  return pipe(
    Layer.effect(
      NpmRegistry,
      Effect.gen(function* () {
        return new NpmRegistryImpl(yield* HttpClient.HttpClient, registryUrl.replace(/\/+$/, ""));
      }),
    ),
    Layer.provide(FetchHttpClient.layer),
  );
}
