import { Context, Data, type Effect, type Option } from "effect";
import type { Account, TrustedPublisher, TrustedPublisherClaims } from "../validators";

/**
 * The registry answered something other than what the operation expects, or could not be reached. `signInExpired`: it
 * said the account's token is no longer valid.
 */
export class RegistryRequestFailed extends Data.TaggedError("RegistryRequestFailed")<{
  readonly operation: string;
  readonly detail: string;
  readonly signInExpired: boolean;
}> {
  override get message(): string {
    return `npm registry: could not ${this.operation}: ${this.detail}`;
  }
}

/** A failure that says nothing of the sign-in. */
export const registryFailure = (operation: string, detail: string): RegistryRequestFailed =>
  new RegistryRequestFailed({ operation, detail, signInExpired: false });

/** One registry operation acting as a person's account. */
export interface AsAccount {
  readonly packageName: string;
  readonly account: Account;
}

/** Whether anyone can read a package; `restricted` needs a paid npm plan. */
export type PackageAccess = "public" | "restricted";

/** A write acting as a person's account. npm's second factor is a security key, not a password this write carries. */
export interface WriteAsAccount extends AsAccount {
  /** npm's one-time result, once its security-key page was approved. */
  readonly maybeOtp: Option.Option<string>;
}

/**
 * npm wants its security key before this write. `pageUrl` is npm's page (`authUrl` on www.npmjs.com). `resultUrl` is
 * npm's `doneUrl`. This connector does not hold the key. It asks the organization's keychain to answer the page, then
 * resubmits the write with the one-time result `doneUrl` returns, in the `npm-otp` header.
 */
export interface SecondFactorRequired {
  readonly status: "secondFactorRequired";
  readonly pageUrl: string;
  readonly resultUrl: string;
}

/** A write's result: what it did, or the second factor a person must answer first. */
export type WriteAnswer<A> = { readonly status: "done"; readonly value: A } | SecondFactorRequired;

/**
 * What npm did when asked to unpublish a whole package. `missing`: npm has no such package, or it was unpublished
 * before. `refusedByPolicy`: npm keeps the package because it fails its unpublish policy
 * (https://docs.npmjs.com/policies/unpublish); `criteria` are the conditions npm names as failed, in its own words
 * ("has dependent packages in the registry"), and none when it names none.
 */
export type Unpublished =
  { readonly status: "unpublished" } | { readonly status: "missing" } | { readonly status: "refusedByPolicy"; readonly criteria: ReadonlyArray<string> };

/**
 * One npm registry, reached over its HTTP API. It holds no credential: each call that acts as an account brings
 * it. A write npm guards with its security key answers `secondFactorRequired` with npm's own page. A password is
 * not accepted.
 */
export interface INpmRegistry {
  /** Deprecates every release without a notice. Existing migration instructions are preserved. */
  deprecate(
    input: WriteAsAccount & { readonly message: string },
  ): Effect.fn.Return<WriteAnswer<"deprecated" | "alreadyDeprecated" | "missing">, RegistryRequestFailed>;
  /**
   * Unpublishes every version of the package, as `npm unpublish <name> --force` does: it reads the package's document as
   * npm's primary holds it, for its revision, then deletes that revision. npm then blocks the name for 24 hours and never
   * accepts any of its versions again. A package npm already marks unpublished is `missing`, and nothing is deleted.
   */
  unpublish(input: WriteAsAccount): Effect.fn.Return<WriteAnswer<Unpublished>, RegistryRequestFailed>;
  /** The package's maintainers' npm usernames, or none when the package does not exist. */
  maintainers(packageName: string): Effect.fn.Return<Option.Option<ReadonlyArray<string>>, RegistryRequestFailed>;
  /** The npm username `account`'s token belongs to. */
  username(account: Account): Effect.fn.Return<string, RegistryRequestFailed>;
  /** Publishes `version` of a new package holding only `package.json`, under the `latest` dist-tag. */
  publishPlaceholder(
    input: WriteAsAccount & { readonly version: string; readonly description: string; readonly access: PackageAccess },
  ): Effect.fn.Return<WriteAnswer<"published">, RegistryRequestFailed>;
  /**
   * The package's GitHub Actions trusted publishers, each `validated` when some version of the package names it as
   * its publisher; publishers of other providers are left out. A read: npm asking for a second factor fails it.
   */
  listTrustedPublishers(input: AsAccount): Effect.fn.Return<ReadonlyArray<TrustedPublisher>, RegistryRequestFailed>;
  /** Checks the exact workflow and direct-publish permission, following npm's web challenge when required. */
  hasTrustedPublisher(input: WriteAsAccount & { readonly claims: TrustedPublisherClaims }): Effect.fn.Return<WriteAnswer<boolean>, RegistryRequestFailed>;
  /**
   * Asks npm to list the package's trusted publishers only for the security-key page npm puts in front of it. It changes
   * nothing at npm. `done` when npm listed them without asking for the key.
   */
  askForSecurityKey(input: AsAccount): Effect.fn.Return<WriteAnswer<"notAsked">, RegistryRequestFailed>;
  /** Adds a trusted publisher allowed to publish the package. */
  addTrustedPublisher(input: WriteAsAccount & { readonly claims: TrustedPublisherClaims }): Effect.fn.Return<WriteAnswer<"added">, RegistryRequestFailed>;
  /** Deletes one trusted publisher; false when the registry has no publisher with that id. */
  removeTrustedPublisher(input: WriteAsAccount & { readonly id: string }): Effect.fn.Return<WriteAnswer<boolean>, RegistryRequestFailed>;
  access(input: AsAccount): Effect.fn.Return<PackageAccess, RegistryRequestFailed>;
  /** Makes a package public or restricted. npm guards it with the account's security key. */
  setAccess(input: WriteAsAccount & { readonly access: PackageAccess }): Effect.fn.Return<WriteAnswer<"changed">, RegistryRequestFailed>;
  /** The names of the packages an npm organization has. */
  packagesOf(input: { readonly organization: string; readonly account: Account }): Effect.fn.Return<ReadonlyArray<string>, RegistryRequestFailed>;
  /** The names of the packages an account may publish, in name order. */
  writablePackagesOf(input: { readonly username: string; readonly account: Account }): Effect.fn.Return<ReadonlyArray<string>, RegistryRequestFailed>;
  organizationExists(input: { readonly organization: string; readonly account: Account }): Effect.fn.Return<boolean, RegistryRequestFailed>;
  /** Ends the account's own token at npm. One npm no longer knows counts as ended. */
  endToken(account: Account): Effect.fn.Return<void, RegistryRequestFailed>;
  /**
   * Exchanges a job's GitHub ID token for a token that may publish only `packageName`, for about an hour. It acts as no
   * account: npm decides from the token's own claims and the package's trusted publishers.
   */
  exchangeIdToken(input: { readonly packageName: string; readonly idToken: string }): Effect.fn.Return<ExchangeAnswer, RegistryRequestFailed>;
}

/** npm's answer to an exchange. `noPublisher`: the package doesn't exist, or none of its publishers trusts the job. */
export type ExchangeAnswer =
  { readonly status: "exchanged"; readonly token: string; readonly expiresAt: number } | { readonly status: "noPublisher"; readonly httpStatus: number };

export class NpmRegistry extends Context.Service<NpmRegistry, INpmRegistry>()("NpmRegistry") {}
