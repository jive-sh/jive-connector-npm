import { submitOrgPasskey } from "./npm/orgPasskey";
import { endWebSession, pollWebApproval, webApproval } from "./npm/webLogin";
import { Effect, Option, pipe } from "effect";
import type { ConnectorSystem, SystemCall, SystemFailure } from "jive-abstract-connector";
import type { packageRegistry } from "jive-abstract-resource-provider-package-registry";
import { npmBlob, parseNpmBlob } from "../blob";
import { npmIdentity } from "../identity";
import { PIPELINE_WORKFLOW_FILE } from "../oidc";
import { internal } from "./_generated/api";
import { env } from "./_generated/server";
import { credentialFor, EVERY_RESOURCE_TYPE } from "./npm/credential";
import { GITHUB_ACTIONS_JWKS_URL, githubKeySet, verifyIdToken } from "./npm/githubIdToken";
import { npmRegistryLayer } from "./npm/impl";
import { NpmRegistry, RegistryRequestFailed, type SecondFactorRequired, type WriteAnswer } from "./npm/interface";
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
  /** The organization's keychain reference for www.npmjs.com, when the connection has one. */
  readonly passkeyId?: string;
}

/** How long a provisioning's claim on a package lasts before another caller may take it over. */
const CLAIM_MS = 5 * 60 * 1000;
/** How long a caller that found the package claimed waits before asking again. */
const RETRY_AFTER_SECONDS = 10;
/** npm makes an organization only in its own web pages. */
const CREATE_ORGANIZATION_URL = "https://www.npmjs.com/org/create";
/** The site whose passkey the organization keychain holds for npm. */
const NPM_RP_ID = "www.npmjs.com";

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

/** What the organization's keychain is asked to approve. The connector keeps the reference, not the key. */
type PasskeyApproval = {
  readonly status: "passkeyApproval";
  readonly reason: string;
  readonly url: string;
  readonly rpId: string;
  readonly passkeyId?: string;
};

const passkeyApproval = (operation: string, pageUrl: string, passkeyId: string | undefined): PasskeyApproval => ({
  status: "passkeyApproval",
  reason: `npm asks for its security key to ${operation}`,
  url: pageUrl,
  rpId: NPM_RP_ID,
  ...(passkeyId === undefined ? {} : { passkeyId }),
});

/** The reference on the credential, or the one the installing app noted for the organization. */
const passkeyIdOf = (call: ResourceCall): Effect.Effect<string | undefined, SystemFailure> =>
  Effect.gen(function* () {
    if (call.token.passkeyId !== undefined) return call.token.passkeyId;
    return (yield* run(() => call.ctx.runQuery(internal.passkeyReference.forOrganization, { organization: call.caller.organization }))) ?? undefined;
  });

/**
 * Asks the installing deployment to sign npm's page with the organization's passkey, then reads the one-time result.
 * When that cannot be finished, the page stays for the next call. The connector does not hold the key.
 */
type PasskeyWrite = "access" | "provision" | "remove";

const withSecurityKey = <A>(
  call: ResourceCall,
  packageName: string,
  operation: string,
  write: PasskeyWrite,
  first: WriteAnswer<A>,
  again: (otp: string) => Effect.Effect<WriteAnswer<A>, RegistryRequestFailed, NpmRegistry>,
): Effect.Effect<{ readonly status: "done"; readonly value: A } | PasskeyApproval, SystemFailure | RegistryRequestFailed, NpmRegistry> =>
  Effect.gen(function* () {
    if (first.status !== "secondFactorRequired") return first;
    const page: SecondFactorRequired = first;
    const approval = yield* approveWithPasskey(call, packageName, operation, write, page);
    const accepted = webApproval(page.pageUrl, page.resultUrl, env.NPM_REGISTRY_URL ?? NPM_REGISTRY_URL);
    if (accepted === null) return approval;
    const signed = yield* run(async () => {
      try {
        return await submitOrgPasskey(call.ctx, call.caller.organization, accepted.page, {
          ...(call.token.passkeyId === undefined ? {} : { credentialId: call.token.passkeyId }),
        });
      } catch {
        return { submitted: false as const, reason: "the organization's passkey could not answer npm" };
      }
    });
    if (!signed.submitted) return approval;
    const polled = yield* run(() => pollWebApproval(accepted.poll, env.NPM_REGISTRY_URL));
    if (polled.status !== "approved") return approval;
    yield* run(() => call.ctx.runMutation(internal.resource.forgetPasskeyApproval, { packageName }));
    const retried = yield* again(polled.otp);
    if (retried.status === "secondFactorRequired") return yield* approveWithPasskey(call, packageName, operation, write, retried);
    return retried;
  });

const approveWithPasskey = (
  call: ResourceCall,
  packageName: string,
  operation: string,
  write: PasskeyWrite,
  page: { readonly pageUrl: string; readonly resultUrl: string },
): Effect.Effect<PasskeyApproval, SystemFailure> =>
  Effect.gen(function* () {
    const passkeyId = yield* passkeyIdOf(call);
    const approval = passkeyApproval(operation, page.pageUrl, passkeyId);
    const accepted = webApproval(page.pageUrl, page.resultUrl, env.NPM_REGISTRY_URL ?? NPM_REGISTRY_URL);
    if (accepted !== null) {
      yield* run(() => call.ctx.runMutation(internal.resource.rememberPasskeyApproval, {
        packageName,
        pageUrl: accepted.page,
        pollUrl: accepted.poll,
        reason: approval.reason,
        rpId: NPM_RP_ID,
        write,
        ...(passkeyId === undefined ? {} : { passkeyId }),
      }));
    }
    return approval;
  });

/**
 * An approval the previous call left open for this write: still waiting, a one-time result to retry with, or nothing.
 * A pending approval for the other write is left in place.
 */
const resumePasskey = (
  call: ResourceCall,
  packageName: string,
  write: PasskeyWrite,
): Effect.Effect<{ readonly otp?: string; readonly waiting?: PasskeyApproval }, SystemFailure> =>
  Effect.gen(function* () {
    const pending = yield* run(() => call.ctx.runQuery(internal.resource.passkeyApprovalFor, { packageName }));
    if (pending === null || pending.write !== write) return {};
    const polled = yield* Effect.tryPromise({
      try: () => pollWebApproval(pending.pollUrl, env.NPM_REGISTRY_URL),
      catch: () => failure("npm's approval could not be read"),
    });
    if (polled.status === "pending") {
      const passkeyId = pending.passkeyId ?? (yield* passkeyIdOf(call));
      return { waiting: {
        status: "passkeyApproval",
        reason: pending.reason,
        url: pending.pageUrl,
        rpId: pending.rpId,
        ...(passkeyId === undefined ? {} : { passkeyId }),
      } };
    }
    yield* run(() => call.ctx.runMutation(internal.resource.forgetPasskeyApproval, { packageName }));
    return polled.status === "approved" ? { otp: polled.otp } : {};
  });

const notAName = (packageName: string) => refused(`${JSON.stringify(packageName)} isn't a name npm gives a package`);

const notBoundHere = (packageName: string) => refused(`${packageName} is provisioned for another code repository`);

/**
 * npm's security-key page for a removal, for a person: a removal can't answer `passkeyApproval` (jive-abstract-connector
 * 0.10.0's contract). Once the page is approved, the next removal sends npm's one-time result.
 */
const personNeededFor = (approval: PasskeyApproval) => ({
  status: "personNeeded" as const,
  reason: `${approval.reason}; approve it on npm's page, then remove the package again`,
  url: approval.url,
});

/** npm's unpublish policy keeps the package; a later removal can succeed once the conditions npm named no longer hold. */
const keptByPolicy = (packageName: string, criteria: ReadonlyArray<string>) =>
  refused(`npm keeps ${packageName} under its unpublish policy (https://docs.npmjs.com/policies/unpublish)${
    criteria.length === 0 ? "" : `: it ${criteria.join(", ")}`}. Nothing changed; remove it again once that no longer holds`);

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
  | PasskeyApproval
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
  readonly otp?: string;
  readonly call: ResourceCall;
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
        const removed = yield* withSecurityKey(
          input.call, packageName, `remove trusted publisher ${id} from ${packageName}`, "provision",
          yield* npm.removeTrustedPublisher({ packageName, id, account, otp: input.otp }),
          (otp) => Effect.gen(function* () { return yield* npm.removeTrustedPublisher({ packageName, id, account, otp }); }),
        );
        if (removed.status !== "done") return removed;
      }
      const startedAt = Date.now();
      if (!(yield* input.prepareWrite({ claims, startedAt }))) return inProgress;
      const added = yield* withSecurityKey(
        input.call, packageName, `register a trusted publisher on ${packageName}`, "provision",
        yield* npm.addTrustedPublisher({ packageName, account, claims, otp: input.otp }),
        (otp) => Effect.gen(function* () { return yield* npm.addTrustedPublisher({ packageName, account, claims, otp }); }),
      );
      if (added.status !== "done") return added;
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
    const resumed = yield* resumePasskey(call, packageName, "provision");
    if (resumed.waiting !== undefined) return resumed.waiting;
    const otp = resumed.otp;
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
          const published = yield* withSecurityKey(
            call, packageName, `publish ${packageName}'s placeholder`, "provision",
            yield* npm.publishPlaceholder({
              packageName, account: token, access: input.access, version: PLACEHOLDER_VERSION, description: placeholderDescription(packageName), otp,
            }),
            (oneTime) => Effect.gen(function* () {
              return yield* npm.publishPlaceholder({
                packageName, account: token, access: input.access, version: PLACEHOLDER_VERSION, description: placeholderDescription(packageName), otp: oneTime,
              });
            }),
          );
          if (published.status !== "done") return published;
        }
        const ready = yield* run(() => ctx.runQuery(internal.resource.packageRecord, { packageName }));
        return yield* ensurePublishers({
          packageName, account: token, publishers: input.publishers, now: Date.now(), prepareWrite, otp, call,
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

  /**
   * The account's token is the credential; npm says whose it is. The blob is `npmBlob`'s JSON. A session from npm's
   * browser login covers every resource type; npm says nothing of what any other token may do, so it covers none.
   */
  exchange: ({ blob }) =>
    pipe(onNpm(Effect.gen(function* () {
      const npm = yield* NpmRegistry;
      const account = parseNpmBlob(blob);
      if (account.token.trim() === "") return yield* Effect.fail({ message: "the npm token is empty" });
      const username = yield* npm.username({ token: account.token });
      return {
        credential: { blob: npmBlob(account), expiresAt: account.sessionExpiresAt ?? null, refreshable: false },
        account: { id: username, name: username },
        covers: account.sessionExpiresAt === undefined ? [] : EVERY_RESOURCE_TYPE,
      };
    })), Effect.mapError(() => ({ ...failure("npm could not verify the account"), code: "npmAccount" }))),

  credentialFor,

  legacyResources: EVERY_RESOURCE_TYPE,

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
          const resumed = yield* resumePasskey(input, id, "access");
          if (resumed.waiting !== undefined) return resumed.waiting;
          const changed = yield* onNpm(Effect.gen(function* () {
            const npm = yield* NpmRegistry;
            return yield* withSecurityKey(
              input, id, `change the access of ${id}`, "access",
              yield* npm.setAccess({ packageName: id, account: token, access, otp: resumed.otp }),
              (otp) => Effect.gen(function* () { return yield* npm.setAccess({ packageName: id, account: token, access, otp }); }),
            );
          }));
          if (changed.status !== "done") return changed;
        }
        const current = access ?? (yield* onNpm(Effect.gen(function* () { return yield* (yield* NpmRegistry).access({ packageName: id, account: token }); })));
        if (publishers !== undefined) return yield* provisionOwned(input, { packageName: id, access: current, publishers });
        const known = knownPublishers(yield* onNpm(Effect.gen(function* () { return yield* (yield* NpmRegistry).listTrustedPublishers({ packageName: id, account: token }); })));
        return { status: "ready" as const, resource: resourceOf({ name: id, access: current, publishers: known }) };
      }),
      // Unpublishes every version. npm's policy decides whether the package can go, and a refusal is never retried here.
      remove: (call) => Effect.gen(function* () {
        const { id, ctx, caller, token, immutableIds } = call;
        if (immutableIds !== null) return pinnedName();
        if (!isPackageName(id)) return notAName(id);
        const owner = yield* run(() => ctx.runQuery(internal.resource.packageOwner, { packageName: id }));
        const maybeRepository = repositoryOf(caller.holder);
        if (Option.isSome(maybeRepository) && owner !== null && owner !== maybeRepository.value) return notBoundHere(id);
        // The package's claim keeps a removal from running beside its provisioning or another removal.
        const holder = crypto.randomUUID();
        const claimed = yield* run(() => ctx.runMutation(internal.resource.claim, { packageName: id, holder, expiresInMs: CLAIM_MS }));
        if (!claimed) return refused(`another call is changing ${id}; remove it again in ${RETRY_AFTER_SECONDS} seconds`);
        const work = Effect.gen(function* () {
          const resumed = yield* resumePasskey(call, id, "remove");
          if (resumed.waiting !== undefined) return personNeededFor(resumed.waiting);
          const outcome = yield* onNpm(Effect.gen(function* () {
            const npm = yield* NpmRegistry;
            return yield* withSecurityKey(
              call, id, `unpublish ${id}`, "remove",
              yield* npm.unpublish({ packageName: id, account: token, otp: resumed.otp }),
              (otp) => Effect.gen(function* () { return yield* npm.unpublish({ packageName: id, account: token, otp }); }),
            );
          }));
          if (outcome.status === "passkeyApproval") return personNeededFor(outcome);
          const unpublished = outcome.value;
          if (unpublished.status === "refusedByPolicy") return keptByPolicy(id, unpublished.criteria);
          // npm no longer has the package, so nothing this component keeps about it holds.
          yield* run(() => ctx.runMutation(internal.resource.forgetPackage, { packageName: id, holder }));
          return unpublished.status === "unpublished" ? { status: "removed" as const } : { status: "missing" as const };
        });
        return yield* pipe(work, Effect.ensuring(pipe(run(() => ctx.runMutation(internal.resource.release, { packageName: id, holder })), Effect.ignore)));
      }),
    },
  },
};
