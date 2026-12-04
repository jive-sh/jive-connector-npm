import { endWebSession } from "./npm/webLogin";
import { Effect, Option, pipe } from "effect";
import type { ConnectorSystem, SystemCall, SystemFailure } from "jive-abstract-connector";
import type { packageRegistry } from "jive-abstract-connector-package-registry";
import { npmBlob, parseNpmBlob } from "../blob";
import { npmIdentity } from "../identity";
import { PIPELINE_WORKFLOW_FILE } from "../oidc";
import { internal } from "./_generated/api";
import { env } from "./_generated/server";
import { GITHUB_ACTIONS_JWKS_URL, githubKeySet, verifyIdToken } from "./npm/githubIdToken";
import { npmRegistryLayer } from "./npm/impl";
import { NpmRegistry, RegistryRequestFailed } from "./npm/interface";
import { isOrganizationName, isPackageName } from "./npm/names";
import { PLACEHOLDER_VERSION, placeholderDescription } from "./placeholder";
import { sameClaims } from "./claims";
import { planPublisher } from "./publisherPlan";
import type { Account, PublisherAttempt, TrustedPublisher, TrustedPublisherClaims } from "./validators";

/**
 * npm, as jive-abstract-connector's `defineConnector` runs it: each function gets the open credential after the grant
 * of its caller was checked, and answers with a resource. The credential is the account's npm token.
 *
 * A package is bound to the code repository that first provisioned it (`packages` table), whatever a grant says: a
 * repository with a grant on every package still can't touch another repository's.
 */

const NPM_REGISTRY_URL = "https://registry.npmjs.org";

/** The token the registry calls use. `endable`: Jive got it for this connection alone, so ending it breaks nothing else. */
export interface NpmToken extends Account {
  readonly endable: boolean;
  readonly sessionExpiresAt?: number;
}

/** How long a provisioning's claim on a package lasts before another caller may take it over. */
const CLAIM_MS = 5 * 60 * 1000;
/** How long a caller that found the package claimed waits before asking again. */
const RETRY_AFTER_SECONDS = 10;
/** npm makes an organization only in its own web pages. */
const CREATE_ORGANIZATION_URL = "https://www.npmjs.com/org/create";

const failure = (message: string): SystemFailure => ({ _tag: "SystemFailure", message });


/** Runs a program against the configured registry, its failures as a system's. */
const onNpm = <A, E extends { readonly message: string }>(program: Effect.Effect<A, E, NpmRegistry>): Effect.Effect<A, SystemFailure> =>
  pipe(
    program,
    Effect.provide(npmRegistryLayer(env.NPM_REGISTRY_URL ?? NPM_REGISTRY_URL)),
    Effect.mapError((error) => failure(error.message)),
  );

/** Runs a component's own function from Effect. */
const run = <A>(call: () => Promise<A>): Effect.Effect<A, SystemFailure> =>
  Effect.tryPromise({ try: call, catch: (error) => failure(error instanceof Error ? error.message : "the component's own call failed") });

/** The code repository a holder is, or none: `repository:<codeRepositoryId>`. */
const repositoryOf = (holder: string): Option.Option<string> =>
  holder.startsWith("repository:") && holder.length > "repository:".length ? Option.some(holder.slice("repository:".length)) : Option.none();

const refused = (reason: string) => ({ status: "refused" as const, reason });
const inProgress = { status: "inProgress" as const, retryAfterSeconds: RETRY_AFTER_SECONDS };

const pinnedName = () => refused("npm exposes no immutable resource id to compare with this grant");

const personNeeded = (operation: string, page: { readonly pageUrl: string }) => ({
  status: "personNeeded" as const,
  reason: `npm asks for its security key to ${operation}`,
  url: page.pageUrl,
});

const notAName = (packageName: string) => refused(`${JSON.stringify(packageName)} isn't a name npm gives a package`);

const notBoundHere = (packageName: string) => refused(`${packageName} is provisioned for another code repository`);

type Access = "public" | "restricted";
type Publisher = { readonly repository: { readonly owner: string; readonly name: string }; readonly workflowFile: string; readonly environment: string };
type ResourceCall = SystemCall<NpmToken>;

type PublisherStatus = "validated" | "unvalidated";
interface KnownPublisher extends Publisher {
  readonly status: PublisherStatus;
}

const resourceOf = (input: { readonly name: string; readonly access: Access; readonly publishers: ReadonlyArray<KnownPublisher> }) => ({
  id: input.name,
  name: input.name,
  access: input.access,
  publishers: [...input.publishers],
});

/** Publishers with the environment the provider's resource names; one with none admits any job and isn't Jive's. */
const knownPublishers = (listed: ReadonlyArray<TrustedPublisher>): ReadonlyArray<KnownPublisher> =>
  listed.flatMap(({ claims, status }) =>
    claims.environment === undefined ? [] : [{ repository: claims.repository, workflowFile: claims.workflowFile, environment: claims.environment, status }]);

/** What provisioning a package came to, before it is recorded. */
type Outcome =
  | { readonly status: "provisioned"; readonly registeredPublishers: Array<{ environment: string; registeredAt: number }>; readonly publishers: ReadonlyArray<KnownPublisher> }
  | typeof inProgress
  | { readonly status: "personNeeded"; readonly reason: string; readonly url: string }
  | { readonly status: "refused"; readonly reason: string };

const claimsOf = (publisher: Publisher): TrustedPublisherClaims => ({
  provider: "github",
  repository: publisher.repository,
  workflowFile: publisher.workflowFile,
  environment: publisher.environment,
});

/**
 * Makes sure each publisher can publish: a validated one, or one Jive registered less than 47 hours ago, is kept; an
 * unvalidated one that is older or unknown may have expired (npm expires a publisher unused for 2 days and doesn't say
 * so), so it is removed and registered again (`planPublisher`).
 */
const ensurePublishers = (input: {
  readonly packageName: string;
  readonly account: Account;
  readonly publishers: ReadonlyArray<Publisher>;
  readonly registeredAt: (environment: string) => Option.Option<number>;
  readonly pendingAttempts: ReadonlyArray<PublisherAttempt>;
  readonly prepareWrite: (publisher?: PublisherAttempt) => Effect.Effect<boolean, SystemFailure>;
  readonly now: number;
}): Effect.Effect<Outcome, RegistryRequestFailed | SystemFailure, NpmRegistry> =>
  Effect.gen(function* () {
    const npm = yield* NpmRegistry;
    const { packageName, account } = input;
    const registered: Array<{ environment: string; registeredAt: number }> = [];
    const known: Array<KnownPublisher> = [];
    for (const publisher of input.publishers) {
      const claims = claimsOf(publisher);
      const listed = yield* npm.listTrustedPublishers({ packageName, account });
      const attempt = input.pendingAttempts.find((entry) => sameClaims(entry.claims, claims));
      const plan = planPublisher({
        listed,
        wanted: claims,
        maybeRegisteredAt: attempt === undefined ? input.registeredAt(publisher.environment) : Option.some(attempt.startedAt),
        now: input.now,
      });
      if (plan.action === "keep") {
        if (attempt !== undefined) registered.push({ environment: publisher.environment, registeredAt: attempt.startedAt });
        const validated = listed.some((publisher) => sameClaims(publisher.claims, claims) && publisher.status === "validated");
        known.push({ ...publisher, status: validated ? "validated" : "unvalidated" });
        continue;
      }
      for (const id of plan.removeIds) {
        if (!(yield* input.prepareWrite())) return inProgress;
        const removed = yield* npm.removeTrustedPublisher({ packageName, id, account });
        if (removed.status === "secondFactorRequired") return personNeeded(`remove trusted publisher ${id} from ${packageName}`, removed);
      }
      const startedAt = Date.now();
      if (!(yield* input.prepareWrite({ claims, startedAt }))) return inProgress;
      const added = yield* npm.addTrustedPublisher({ packageName, account, claims });
      if (added.status === "secondFactorRequired") return personNeeded(`register a trusted publisher on ${packageName}`, added);
      registered.push({ environment: publisher.environment, registeredAt: startedAt });
      known.push({ ...publisher, status: "unvalidated" });
    }
    return { status: "provisioned", registeredPublishers: registered, publishers: known } as const;
  });

/** The repository that may act on a package: its binding, or the caller if it has none. */
const boundHere = (record: { readonly codeRepositoryId: string } | null, codeRepositoryId: string): boolean =>
  record === null || record.codeRepositoryId === codeRepositoryId;

/** Provisions with the package's claim held, and records what it did: the standard call, as `packages.create`. */
const provisionOwned = (call: ResourceCall, input: {
  readonly packageName: string;
  readonly access: Access;
  readonly publishers: ReadonlyArray<Publisher>;
}) =>
  Effect.gen(function* () {
    const { ctx, caller, token } = call;
    if (call.immutableIds !== null) return pinnedName();
    const maybeRepository = repositoryOf(caller.holder);
    if (Option.isNone(maybeRepository)) return refused("only a code repository's deploy job or its owner provisions a package");
    const codeRepositoryId = maybeRepository.value;
    const { packageName } = input;
    if (!isPackageName(packageName)) return notAName(packageName);
    if (input.publishers.length === 0) return refused("a package needs a publisher: the repository, workflow and environment that publishes it");
    // npm reads a publisher with no environment as one that admits every job.
    if (input.publishers.some((publisher) => publisher.environment === "")) return refused("a publisher needs the GitHub Actions environment the job publishes from");
    const readOwner = run(() => ctx.runQuery(internal.resource.packageOwner, { packageName }));
    const owner = yield* readOwner;
    if (owner !== null && owner !== codeRepositoryId) return notBoundHere(packageName);
    const previous = yield* run(() => ctx.runQuery(internal.resource.packageRecord, { packageName }));
    if (previous?.codeRepositoryId === codeRepositoryId && input.publishers.every((publisher) =>
      publisher.workflowFile === PIPELINE_WORKFLOW_FILE && previous.verifiedPublishers?.some((verified) =>
        sameClaims(claimsOf(publisher), claimsOf({ ...verified, workflowFile: PIPELINE_WORKFLOW_FILE }))))) {
      // The publish step still proves current npm acceptance by exchanging its own signed GitHub identity.
      return { status: "ready" as const, resource: resourceOf({ name: packageName, access: input.access,
        publishers: input.publishers.map((publisher) => ({ ...publisher, status: "unvalidated" as const })) }) };
    }
    const holder = crypto.randomUUID();
    const claimed = yield* run(() => ctx.runMutation(internal.resource.claim, { packageName, holder, expiresInMs: CLAIM_MS }));
    if (!claimed) return inProgress;
    const claim = { packageName, codeRepositoryId, holder };
    const prepareWrite = (publisher?: PublisherAttempt) => run(() => ctx.runMutation(internal.resource.prepareWrite, {
      ...claim, ...(publisher === undefined ? {} : { publisher }),
    }));
    const work = Effect.gen(function* () {
      const outcome = yield* onNpm(Effect.gen(function* () {
        const npm = yield* NpmRegistry;
        const maintainers = yield* npm.maintainers(packageName);
        if (Option.isSome(maintainers) && !maintainers.value.includes(yield* npm.username(token))) {
          return refused(`${packageName} exists on npm and the organization's npm account does not maintain it`);
        }
        const reservation = yield* run(() => ctx.runMutation(internal.resource.reservePackage, claim));
        if (reservation === "claimLost") return inProgress;
        if (reservation === "boundElsewhere") return notBoundHere(packageName);
        if (Option.isNone(maintainers)) {
          if (!(yield* prepareWrite())) return inProgress;
          const published = yield* npm.publishPlaceholder({
            packageName, account: token, access: input.access, version: PLACEHOLDER_VERSION, description: placeholderDescription(packageName),
          });
          if (published.status === "secondFactorRequired") return personNeeded(`publish ${packageName}'s placeholder`, published);
        }
        const ready = yield* run(() => ctx.runQuery(internal.resource.packageRecord, { packageName }));
        return yield* ensurePublishers({
          packageName, account: token, publishers: input.publishers, now: Date.now(), prepareWrite,
          pendingAttempts: reservation.publisherAttempts,
          registeredAt: (environment) => Option.fromUndefinedOr(ready?.trustedPublishers.find((entry) => entry.environment === environment)?.registeredAt),
        });
      }));
      if (outcome.status !== "provisioned") return outcome;
      const recorded = yield* run(() => ctx.runMutation(internal.resource.recordProvisioned, {
        ...claim, registeredPublishers: outcome.registeredPublishers, now: Date.now(),
      }));
      if (!recorded) {
        const currentOwner = yield* readOwner;
        return currentOwner !== null && currentOwner !== codeRepositoryId ? notBoundHere(packageName) : inProgress;
      }
      return { status: "ready" as const, resource: resourceOf({ name: packageName, access: input.access, publishers: outcome.publishers }) };
    });
    return yield* pipe(work, Effect.ensuring(pipe(run(() => ctx.runMutation(internal.resource.release, { packageName, holder })), Effect.ignore)));
  });

/** npm, for `defineConnector`. */
export const npmSystem: ConnectorSystem<[typeof packageRegistry], NpmToken> = {
  system: npmIdentity.system,

  refusals: {
    npmAccount: "npm could not verify the account; connect npm again",
    notRefreshable: "an npm connection can't be renewed; connect npm again",
  },

  tokenOf: (blob) => parseNpmBlob(blob),

  secretsOf: ({ token }) => [token],

  /** The account's token is the credential; npm says whose it is. The blob is `npmBlob`'s JSON. */
  exchange: ({ blob }) =>
    pipe(onNpm(Effect.gen(function* () {
      const npm = yield* NpmRegistry;
      const account = parseNpmBlob(blob);
      if (account.token.trim() === "") return yield* Effect.fail({ message: "the npm token is empty" });
      const username = yield* npm.username({ token: account.token });
      return { credential: { blob: npmBlob(account), expiresAt: account.sessionExpiresAt ?? null, refreshable: false }, account: { id: username, name: username } };
    })), Effect.mapError(() => ({ ...failure("npm could not verify the account"), code: "npmAccount" }))),

  /** Ends only a token Jive made for this connection: a token the organization's pipelines also use must outlive it. */
  end: ({ token }) => {
    if (!token.endable) return Effect.void;
    if (token.sessionExpiresAt === undefined) return onNpm(Effect.gen(function* () { yield* (yield* NpmRegistry).endToken(token); }));
    return Effect.flatMap(run(() => endWebSession(token.token, env.NPM_REGISTRY_URL)), (ended) => ended ? Effect.void : Effect.fail(failure("npm could not end the browser session")));
  },

  // npm issues nothing that can be renewed without a person, so no connection of npm says it is refreshable.
  refresh: () => Effect.fail({ ...failure("an npm connection can't be renewed; connect npm again"), code: "notRefreshable" }),

  issue: ({ token: _token, ctx, caller, grant, job, immutableIds }) =>
    Effect.gen(function* () {
      if (immutableIds !== null) return pinnedName();
      if (grant.resourceType !== "package" || grant.permission !== "publish") return refused("npm issues a token for publishing a package, and nothing else");
      if (job.step !== "deploy") return refused("only a deploy job gets a token to publish with");
      if (job.environment === null) return refused("the job names no GitHub Actions environment");
      if (caller.holder !== `repository:${job.repository.id}`) return refused("the caller isn't the job's own code repository");
      const packageName = grant.instance;
      if (!isPackageName(packageName)) return notAName(packageName);
      const record = yield* run(() => ctx.runQuery(internal.resource.packageRecord, { packageName }));
      const owner = record?.codeRepositoryId ?? (yield* run(() => ctx.runQuery(internal.resource.packageOwner, { packageName })));
      if (owner !== null && owner !== job.repository.id) return notBoundHere(packageName);
      if (job.idToken === null) return refused("the job sent no GitHub ID token for npm (audience npm:registry.npmjs.org)");
      const idToken = job.idToken;
      const verified = yield* pipe(
        verifyIdToken({
          idToken,
          expected: { repository: { owner: job.repository.owner, name: job.repository.name }, environment: job.environment },
          keys: githubKeySet(env.GITHUB_ACTIONS_JWKS_URL ?? GITHUB_ACTIONS_JWKS_URL),
        }),
        Effect.result,
      );
      if (verified._tag === "Failure") return refused(verified.failure.message);
      if (record === null) return { status: "unavailable" as const, reason: `${packageName} isn't provisioned for this code repository` };
      const exchanged = yield* onNpm(Effect.gen(function* () {
        return yield* (yield* NpmRegistry).exchangeIdToken({ packageName, idToken });
      }));
      return exchanged.status === "exchanged"
        ? { status: "issued" as const, variables: { NPM_TOKEN: exchanged.token }, expiresAt: exchanged.expiresAt }
        : { status: "unavailable" as const, reason: `npm has no publisher of ${packageName} that trusts this job (it answered ${exchanged.httpStatus})` };
    }),

  resources: {
    /** An npm organization. npm makes one only on its web pages, and has no API to list a person's. */
    organization: {
      create: () => Effect.succeed({ status: "personNeeded" as const, reason: "npm makes an organization only on its own page", url: CREATE_ORGANIZATION_URL }),
      get: ({ id, token, immutableIds }) => onNpm(Effect.gen(function* () {
        if (immutableIds !== null) return { status: "missing" as const };
        const npm = yield* NpmRegistry;
        if (!isOrganizationName(id)) return { status: "missing" as const };
        return (yield* npm.organizationExists({ organization: id, account: token }))
          ? { status: "found" as const, resource: { id, name: id } }
          : { status: "missing" as const };
      })),
      list: () => Effect.fail(failure("npm has no way to list the organizations of an account")),
      update: ({ id, immutableIds }) => Effect.succeed(immutableIds !== null ? pinnedName() : { status: "ready" as const, resource: { id, name: id } }),
      remove: ({ id, immutableIds }) => Effect.succeed(immutableIds !== null ? pinnedName() : { status: "personNeeded" as const, reason: "npm deletes an organization only on its own page", url: `https://www.npmjs.com/settings/${encodeURIComponent(id)}/members` }),
    },
    package: {
      create: (input) => provisionOwned(input, { packageName: input.spec.name, access: input.spec.access, publishers: input.spec.publishers }),
      get: ({ id, token, caller, ctx, immutableIds }) => Effect.gen(function* () {
        if (immutableIds !== null) return { status: "missing" as const };
        if (!isPackageName(id)) return { status: "missing" as const };
        const owner = yield* run(() => ctx.runQuery(internal.resource.packageOwner, { packageName: id }));
        const maybeRepository = repositoryOf(caller.holder);
        if (Option.isSome(maybeRepository) && owner !== null && owner !== maybeRepository.value) return { status: "missing" as const };
        return yield* onNpm(Effect.gen(function* () {
          const npm = yield* NpmRegistry;
          if (Option.isNone(yield* npm.maintainers(id))) return { status: "missing" as const };
          const publishers = knownPublishers(yield* npm.listTrustedPublishers({ packageName: id, account: token }));
          const access = yield* npm.access({ packageName: id, account: token });
          return { status: "found" as const, resource: resourceOf({ name: id, access, publishers }) };
        }));
      }),
      // npm lists packages by organization without their publishers, so those are read by `get`, one package at a time.
      list: ({ parent, token, caller }) => onNpm(Effect.gen(function* () {
        if (!caller.holder.startsWith("account:") || caller.holder.length === "account:".length) {
          return yield* Effect.fail(failure("only an account holder with a grant may list an npm scope"));
        }
        if (!parent.scope.startsWith("@")) return yield* Effect.fail(failure("npm cannot list unscoped packages"));
        const organization = parent.scope.slice(1);
        if (!isOrganizationName(organization)) return yield* Effect.fail(failure("that isn't a name npm gives an organization"));
        const names = yield* (yield* NpmRegistry).packagesOf({ organization, account: token });
        return names.filter((name) => name.startsWith(parent.scope + "/") && isPackageName(name))
          .map((name) => resourceOf({ name, access: "public", publishers: [] }));
      })),
      update: (input) => Effect.gen(function* () {
        const { id, changes, ctx, caller, token } = input;
        if (input.immutableIds !== null) return pinnedName();
        if (!isPackageName(id)) return notAName(id);
        const record = yield* run(() => ctx.runQuery(internal.resource.packageRecord, { packageName: id }));
        const maybeRepository = repositoryOf(caller.holder);
        if (record === null || Option.isNone(maybeRepository)) return { status: "missing" as const };
        if (!boundHere(record, maybeRepository.value)) return notBoundHere(id);
        const { access, publishers } = changes;
        if (access !== undefined) {
          const changed = yield* onNpm(Effect.gen(function* () { return yield* (yield* NpmRegistry).setAccess({ packageName: id, account: token, access }); }));
          if (changed.status === "secondFactorRequired") return personNeeded(`change the access of ${id}`, changed);
        }
        const current = access ?? (yield* onNpm(Effect.gen(function* () { return yield* (yield* NpmRegistry).access({ packageName: id, account: token }); })));
        if (publishers !== undefined) return yield* provisionOwned(input, { packageName: id, access: current, publishers });
        const known = knownPublishers(yield* onNpm(Effect.gen(function* () { return yield* (yield* NpmRegistry).listTrustedPublishers({ packageName: id, account: token }); })));
        return { status: "ready" as const, resource: resourceOf({ name: id, access: current, publishers: known }) };
      }),
      // npm unpublishes only within its policy and only for a person; Jive never deletes a published package.
      remove: ({ id, ctx, caller, immutableIds }) => Effect.gen(function* () {
        if (immutableIds !== null) return pinnedName();
        if (!isPackageName(id)) return notAName(id);
        const owner = yield* run(() => ctx.runQuery(internal.resource.packageOwner, { packageName: id }));
        const maybeRepository = repositoryOf(caller.holder);
        if (Option.isSome(maybeRepository) && owner !== null && owner !== maybeRepository.value) return notBoundHere(id);
        const exists = yield* onNpm(Effect.gen(function* () { return yield* (yield* NpmRegistry).packageExists(id); }));
        if (!exists) return { status: "missing" as const };
        return { status: "personNeeded" as const, reason: "only a person removes a package from npm", url: `https://www.npmjs.com/package/${id}/access` };
      }),
    },
  },
};
