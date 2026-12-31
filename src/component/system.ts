import { PASSKEY_STEP, passkeyAccepted, submitOrgPasskey, type SubmitOrgPasskeyResult } from "./npm/orgPasskey";
import { npmRegistryUrl } from "./npm/registryUrl";
import { endWebSession, pollWebApproval, webApprovalOf, type WebApprovalAnswer } from "./npm/webLogin";
import { Array as Arr, Data, Effect, Option, Record, Schedule, pipe } from "effect";
import {
  organizationPasskeyStep,
  signInExpired,
  type ConnectorSystem,
  type SetupStep,
  type SystemCall,
  type SystemCtx,
  type SystemError,
  type SystemFailure,
} from "jive-abstract-connector";
import type { packageRegistry } from "jive-resource-provider-package-registry";
import { npmBlob, parseNpmBlob } from "../blob";
import { npmIdentity } from "../identity";
import { NPM_RP_ID, npmPasskeySetupInstructions, npmTfaSettingsPathSegments } from "../npmSecurityKey";
import { PIPELINE_WORKFLOW_FILE } from "../oidc";
import { internal } from "./_generated/api";
import { env } from "./_generated/server";
import { credentialFor, EVERY_RESOURCE_TYPE } from "./npm/credential";
import { GITHUB_ACTIONS_JWKS_URL, githubKeySet, verifyIdToken } from "./npm/githubIdToken";
import { npmRegistryLayer } from "./npm/impl";
import { NpmRegistry, RegistryRequestFailed, type SecondFactorRequired, type WriteAnswer } from "./npm/interface";
import { isOrganizationName, isPackageName, repositoryNameOf } from "./npm/names";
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

/** The token the registry calls use. `endable`: Jive got it for this connection alone, so ending it breaks nothing else. */
export interface NpmToken extends Account {
  readonly endable: boolean;
  readonly maybeSessionExpiresAt: Option.Option<number>;
  /** The organization's keychain reference for www.npmjs.com, when the connection has one. */
  readonly maybePasskeyId: Option.Option<string>;
}

/** How long a provisioning's claim on a package lasts before another caller may take it over. */
const CLAIM_MS = 5 * 60 * 1000;
/** How long a caller that found the package claimed waits before asking again. */
const RETRY_AFTER_SECONDS = 10;
/** npm makes an organization only in its own web pages. */
const CREATE_ORGANIZATION_URL = "https://www.npmjs.com/org/create";

const failure = (message: string): SystemFailure => ({ _tag: "SystemFailure", message, maybeCode: Option.none() });

/** Runs a program against the configured registry. */
const onRegistry = <A, E>(program: Effect.Effect<A, E, NpmRegistry>): Effect.Effect<A, E> => Effect.provide(program, npmRegistryLayer(npmRegistryUrl()));

/** Runs a connection's program against the registry, its failures as a system's: npm refusing the token is an expired sign-in. */
const onNpm = <A, E extends { readonly message: string }>(program: Effect.Effect<A, E, NpmRegistry>): Effect.Effect<A, SystemError> =>
  Effect.mapError(onRegistry(program), (error) => (error instanceof RegistryRequestFailed && error.signInExpired ? signInExpired : failure(error.message)));

/** Runs a component's own function from Effect. */
const run = <A>(call: () => Promise<A>): Effect.Effect<A, SystemFailure> =>
  Effect.tryPromise({ try: call, catch: (error) => failure(error instanceof Error ? error.message : "the component's own call failed") });

/** The same for a function that answers null when it has nothing. */
const maybeFound = <A>(call: () => Promise<A>): Effect.Effect<Option.Option<NonNullable<A>>, SystemFailure> => Effect.map(run(call), Option.fromNullishOr);

/** The code repository a holder is, or none: `repository:<codeRepositoryId>`. */
const repositoryOf = (holder: string): Option.Option<string> =>
  holder.startsWith("repository:") && holder.length > "repository:".length ? Option.some(holder.slice("repository:".length)) : Option.none();

/** The installing organization's deploy-time setup caller (`organization:deploy-setup:<uuid>`). */
const DEPLOY_SETUP_HOLDER = /^organization:deploy-setup:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
/** A GitHub repository's lasting numeric id. */
const REPOSITORY_IMMUTABLE_ID = /^\d{1,20}$/;
/** One segment of a GitHub repository's owner or name: ASCII identifier characters, never a path step. */
const REPOSITORY_SEGMENT = /^[\w.-]{1,100}$/;
/** The default GitHub Actions deploy environment when `packages.setup` omits `environment`. */
const DEFAULT_PUBLISH_ENVIRONMENT = "latest";

const isRepositorySegment = (segment: string): boolean => REPOSITORY_SEGMENT.test(segment) && segment !== "." && segment !== "..";

const githubRepositoryOf = (id: string): Option.Option<{ readonly owner: string; readonly name: string }> =>
  Option.filter(repositoryNameOf(id), ({ owner, name }) => isRepositorySegment(owner) && isRepositorySegment(name));

const partsMatchRepository = (parts: Readonly<Record<string, string>>, repository: { readonly owner: string; readonly name: string }): boolean =>
  Object.keys(parts).length === 2 &&
  Option.exists(Record.get(parts, "organization"), (organization) => organization.toLowerCase() === repository.owner.toLowerCase()) &&
  Option.exists(Record.get(parts, "name"), (name) => name.toLowerCase() === repository.name.toLowerCase());

const isAllowedSetupHolder = (holder: string): boolean => DEPLOY_SETUP_HOLDER.test(holder);

const refused = (reason: string) => ({ status: "refused" as const, reason });
const inProgress = { status: "inProgress" as const, retryAfterSeconds: RETRY_AFTER_SECONDS };

const pinnedName = () => refused("npm exposes no immutable resource id to compare with this grant");

/** What the organization's keychain is asked to approve. The connector keeps the reference, not the key. */
type PasskeyApproval = {
  readonly status: "passkeyApproval";
  readonly reason: string;
  readonly url: string;
  readonly rpId: string;
  readonly maybePasskeyId: Option.Option<string>;
};

const passkeyApproval = (operation: string, pageUrl: string, maybePasskeyId: Option.Option<string>): PasskeyApproval => ({
  status: "passkeyApproval",
  reason: `npm asks for its security key to ${operation}`,
  url: pageUrl,
  rpId: NPM_RP_ID,
  maybePasskeyId,
});

/** The reference on the credential, or the one the installing app noted for the organization. */
const passkeyIdOf = (call: ResourceCall): Effect.Effect<Option.Option<string>, SystemFailure> =>
  Option.isSome(call.token.maybePasskeyId)
    ? Effect.succeed(call.token.maybePasskeyId)
    : maybeFound(() => call.ctx.runQuery(internal.passkeyReference.forOrganization, { organization: call.caller.organization }));

/** Answers one of npm's security-key pages with the organization's passkey, or says why it couldn't. */
const answerPage = (
  ctx: SystemCtx,
  { organization, pageUrl, token }: { readonly organization: string; readonly pageUrl: string; readonly token: NpmToken },
): Effect.Effect<SubmitOrgPasskeyResult> =>
  Effect.orElseSucceed(
    run(() => submitOrgPasskey(ctx, { organization, pageUrl, maybeCredentialId: token.maybePasskeyId })),
    () => ({ submitted: false, reason: "the organization's passkey could not answer npm" }),
  );

/** How many additional polls after submitting npm's security-key page while npm still answers pending (202/403/429/5xx). */
const APPROVAL_POLL_RETRIES = 7;
/** Delay between approval polls while waiting for npm (or a poll from the originating Convex egress IP) to confirm. */
const APPROVAL_POLL_SPACE = "250 millis";

/**
 * Polls npm's approval result endpoint, retrying briefly while npm answers `pending` (brief propagation delay or a
 * cross-IP 403 from Convex egress rotation) before settling on `approved`, `expired`, or `pending`.
 */
const pollApprovalUntilSettled = (pollUrl: string): Effect.Effect<WebApprovalAnswer, SystemFailure> =>
  Effect.gen(function* () {
    const settled = yield* pipe(
      Effect.gen(function* () {
        const answer = yield* run(() => pollWebApproval(pollUrl, npmRegistryUrl()));
        if (answer.status === "pending") return yield* Effect.fail("pending" as const);
        return answer;
      }),
      Effect.retry({ schedule: Schedule.spaced(APPROVAL_POLL_SPACE), times: APPROVAL_POLL_RETRIES, while: (error) => error === "pending" }),
      Effect.result,
    );
    if (settled._tag === "Success") return settled.success;
    if (settled.failure === "pending") return { status: "pending" as const };
    return yield* Effect.fail(settled.failure);
  });

/**
 * npm's own proof that the organization's passkey is a security key of the account. npm puts its security-key page in
 * front of a package's trusted publishers (https://github.com/npm/cli/blob/latest/lib/commands/trust/list.js reads them
 * through its second-factor prompt). The passkey answers that page as it would before a real write, and only npm's
 * "approved" passes. Nothing is changed: the one-time result npm gives is never used.
 */
const provePasskey = ({ ctx, token, connection, organization, account }: Parameters<SetupStep<NpmToken>["prove"]>[0]) =>
  Effect.gen(function* () {
    const npm = yield* NpmRegistry;
    const maybePackage = Arr.head(yield* npm.writablePackagesOf({ username: account.name, account: token }));
    if (Option.isNone(maybePackage)) {
      return yield* Effect.fail(
        failure(`${account.name} has no npm package yet, and npm asks for a security key only on one. The key is checked when Jive creates the first`),
      );
    }
    const page = yield* npm.askForSecurityKey({ packageName: maybePackage.value, account: token });
    if (page.status !== "secondFactorRequired")
      return yield* Effect.fail(failure("npm didn't ask for a security key, so it can't show whether this one was added. Try again in a few minutes"));
    const maybeApproval = webApprovalOf(page.pageUrl, page.resultUrl, npmRegistryUrl());
    if (Option.isNone(maybeApproval)) return yield* Effect.fail(failure("npm returned an approval page this connector doesn't answer"));
    const accepted = maybeApproval.value;
    const signed = yield* answerPage(ctx, { organization, pageUrl: accepted.page, token });
    if (!signed.submitted) return yield* Effect.fail(failure(`npm didn't accept the key: ${signed.reason}`));
    const polled = yield* pollApprovalUntilSettled(accepted.poll);
    if (polled.status !== "approved") return yield* Effect.fail(failure("npm hasn't confirmed the key"));
    yield* run(() => passkeyAccepted(ctx, { organization, connection, credentialId: signed.credentialId }));
  });

/** The person adds the organization's passkey as a security key of the npm account, on npm's own two-factor page. */
const passkeyStep: SetupStep<NpmToken> = organizationPasskeyStep({
  step: PASSKEY_STEP,
  rpId: NPM_RP_ID,
  instructions: ({ organization }) => npmPasskeySetupInstructions(organization),
  pagePathSegmentsOf: ({ account }) => npmTfaSettingsPathSegments(account.name),
  prove: (input) => onNpm(provePasskey(input)),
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
    const maybeApproval = webApprovalOf(page.pageUrl, page.resultUrl, npmRegistryUrl());
    if (Option.isNone(maybeApproval)) return approval;
    const accepted = maybeApproval.value;
    const { organization } = call.caller;
    const signed = yield* answerPage(call.ctx, { organization, pageUrl: accepted.page, token: call.token });
    if (!signed.submitted) return approval;
    const polled = yield* pollApprovalUntilSettled(accepted.poll);
    if (polled.status !== "approved") return approval;
    yield* run(() => passkeyAccepted(call.ctx, { organization, connection: call.connection, credentialId: signed.credentialId }));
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
    const maybePasskeyId = yield* passkeyIdOf(call);
    const approval = passkeyApproval(operation, page.pageUrl, maybePasskeyId);
    const maybeApproval = webApprovalOf(page.pageUrl, page.resultUrl, npmRegistryUrl());
    if (Option.isSome(maybeApproval)) {
      const accepted = maybeApproval.value;
      yield* run(() =>
        call.ctx.runMutation(internal.resource.rememberPasskeyApproval, {
          packageName,
          pageUrl: accepted.page,
          pollUrl: accepted.poll,
          reason: approval.reason,
          rpId: NPM_RP_ID,
          write,
          ...Record.getSomes({ passkeyId: maybePasskeyId }),
        }),
      );
    }
    return approval;
  });

/** What an approval an earlier call left open came to. */
type Resumed = Data.TaggedEnum<{
  Waiting: { readonly approval: PasskeyApproval };
  /** The write may go ahead, with npm's one-time result if a page was approved for it. */
  Ready: { readonly maybeOtp: Option.Option<string> };
}>;
const Resumed = Data.taggedEnum<Resumed>();

/**
 * An approval the previous call left open for this write: still waiting, a one-time result to retry with, or nothing.
 * A pending approval for the other write is left in place.
 */
const resumePasskey = (call: ResourceCall, packageName: string, write: PasskeyWrite): Effect.Effect<Resumed, SystemFailure> =>
  Effect.gen(function* () {
    const maybePending = yield* maybeFound(() => call.ctx.runQuery(internal.resource.passkeyApprovalFor, { packageName }));
    if (Option.isNone(maybePending) || maybePending.value.write !== write) return Resumed.Ready({ maybeOtp: Option.none() });
    const pending = maybePending.value;
    const polled = yield* Effect.tryPromise({
      try: () => pollWebApproval(pending.pollUrl, npmRegistryUrl()),
      catch: () => failure("npm's approval could not be read"),
    });
    if (polled.status === "pending") {
      const maybeNoted = Option.fromUndefinedOr(pending.passkeyId);
      const maybePasskeyId = Option.isSome(maybeNoted) ? maybeNoted : yield* passkeyIdOf(call);
      return Resumed.Waiting({
        approval: {
          status: "passkeyApproval",
          reason: pending.reason,
          url: pending.pageUrl,
          rpId: pending.rpId,
          maybePasskeyId,
        },
      });
    }
    yield* run(() => call.ctx.runMutation(internal.resource.forgetPasskeyApproval, { packageName }));
    return Resumed.Ready({ maybeOtp: polled.status === "approved" ? Option.some(polled.otp) : Option.none() });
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
  refused(
    `npm keeps ${packageName} under its unpublish policy (https://docs.npmjs.com/policies/unpublish)${
      criteria.length === 0 ? "" : `: it ${criteria.join(", ")}`
    }. Nothing changed; remove it again once that no longer holds`,
  );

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
    Option.toArray(Option.fromUndefinedOr(claims.environment)).map((environment) => ({
      repository: claims.repository,
      workflowFile: claims.workflowFile,
      environment,
      status,
    })),
  );

/** What provisioning a package came to, before it is recorded. */
type Outcome =
  | {
      readonly status: "provisioned";
      readonly registeredPublishers: Array<{ environment: string; registeredAt: number }>;
      readonly publishers: ReadonlyArray<KnownPublisher>;
    }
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
  readonly prepareWrite: (maybePublisher: Option.Option<PublisherAttempt>) => Effect.Effect<boolean, SystemFailure>;
  readonly now: number;
  readonly maybeOtp: Option.Option<string>;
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
      const maybeStartedAt = Option.map(
        Arr.findFirst(input.pendingAttempts, (entry) => sameClaims(entry.claims, claims)),
        ({ startedAt }) => startedAt,
      );
      const plan = planPublisher({
        listed,
        wanted: claims,
        maybeRegisteredAt: Option.orElse(maybeStartedAt, () => input.registeredAt(publisher.environment)),
        now: input.now,
      });
      if (plan.action === "keep") {
        for (const registeredAt of Option.toArray(maybeStartedAt)) registered.push({ environment: publisher.environment, registeredAt });
        const validated = listed.some((publisher) => sameClaims(publisher.claims, claims) && publisher.status === "validated");
        known.push({ ...publisher, status: validated ? "validated" : "unvalidated" });
        continue;
      }
      for (const id of plan.removeIds) {
        if (!(yield* input.prepareWrite(Option.none()))) return inProgress;
        const removed = yield* withSecurityKey(
          input.call,
          packageName,
          `remove trusted publisher ${id} from ${packageName}`,
          "provision",
          yield* npm.removeTrustedPublisher({ packageName, id, account, maybeOtp: input.maybeOtp }),
          (otp) => Effect.gen(() => npm.removeTrustedPublisher({ packageName, id, account, maybeOtp: Option.some(otp) })),
        );
        if (removed.status !== "done") return removed;
      }
      const startedAt = Date.now();
      if (!(yield* input.prepareWrite(Option.some({ claims, startedAt })))) return inProgress;
      const added = yield* withSecurityKey(
        input.call,
        packageName,
        `register a trusted publisher on ${packageName}`,
        "provision",
        yield* npm.addTrustedPublisher({ packageName, account, claims, maybeOtp: input.maybeOtp }),
        (otp) => Effect.gen(() => npm.addTrustedPublisher({ packageName, account, claims, maybeOtp: Option.some(otp) })),
      );
      if (added.status !== "done") return added;
      registered.push({ environment: publisher.environment, registeredAt: startedAt });
      known.push({ ...publisher, status: "unvalidated" });
    }
    return { status: "provisioned", registeredPublishers: registered, publishers: known } as const;
  });

/** Provisions a package for `codeRepositoryId` with the package's claim held, and records what it did. */
const provisionForRepository = (
  call: ResourceCall,
  input: {
    readonly codeRepositoryId: string;
    readonly packageName: string;
    readonly access: Access;
    readonly publishers: ReadonlyArray<Publisher>;
  },
) =>
  Effect.gen(function* () {
    const { ctx, token } = call;
    const { codeRepositoryId, packageName } = input;
    if (!isPackageName(packageName)) return notAName(packageName);
    if (input.publishers.length === 0) return refused("a package needs a publisher: the repository, workflow and environment that publishes it");
    // npm reads a publisher with no environment as one that admits every job.
    if (input.publishers.some((publisher) => publisher.environment === ""))
      return refused("a publisher needs the GitHub Actions environment the job publishes from");
    const isBoundElsewhere = Effect.map(
      maybeFound(() => ctx.runQuery(internal.resource.packageOwner, { packageName })),
      Option.exists((owner) => owner !== codeRepositoryId),
    );
    if (yield* isBoundElsewhere) return notBoundHere(packageName);
    const maybePrevious = yield* maybeFound(() => ctx.runQuery(internal.resource.packageRecord, { packageName }));
    const maybeVerified = pipe(
      maybePrevious,
      Option.filter((previous) => previous.codeRepositoryId === codeRepositoryId),
      Option.flatMap((previous) => Option.fromUndefinedOr(previous.verifiedPublishers)),
    );
    if (
      Option.exists(maybeVerified, (verified) =>
        input.publishers.every(
          (publisher) =>
            publisher.workflowFile === PIPELINE_WORKFLOW_FILE &&
            verified.some((one) => sameClaims(claimsOf(publisher), claimsOf({ ...one, workflowFile: PIPELINE_WORKFLOW_FILE }))),
        ),
      )
    ) {
      // The publish step still proves current npm acceptance by exchanging its own signed GitHub identity.
      return {
        status: "ready" as const,
        resource: resourceOf({
          name: packageName,
          access: input.access,
          publishers: input.publishers.map((publisher) => ({ ...publisher, status: "unvalidated" as const })),
        }),
      };
    }
    const resumed = yield* resumePasskey(call, packageName, "provision");
    if (resumed._tag === "Waiting") return resumed.approval;
    const { maybeOtp } = resumed;
    const holder = crypto.randomUUID();
    const claimed = yield* run(() => ctx.runMutation(internal.resource.claim, { packageName, holder, expiresInMs: CLAIM_MS }));
    if (!claimed) return inProgress;
    const claim = { packageName, codeRepositoryId, holder };
    const prepareWrite = (maybePublisher: Option.Option<PublisherAttempt>) =>
      run(() =>
        ctx.runMutation(internal.resource.prepareWrite, {
          ...claim,
          ...Record.getSomes({ publisher: maybePublisher }),
        }),
      );
    const work = Effect.gen(function* () {
      const outcome = yield* onNpm(
        Effect.gen(function* () {
          const npm = yield* NpmRegistry;
          const maybeMaintainers = yield* npm.maintainers(packageName);
          if (Option.isSome(maybeMaintainers) && !maybeMaintainers.value.includes(yield* npm.username(token))) {
            return refused(`${packageName} exists on npm and the organization's npm account does not maintain it`);
          }
          const reservation = yield* run(() => ctx.runMutation(internal.resource.reservePackage, claim));
          if (reservation === "claimLost") return inProgress;
          if (reservation === "boundElsewhere") return notBoundHere(packageName);
          if (Option.isNone(maybeMaintainers)) {
            if (!(yield* prepareWrite(Option.none()))) return inProgress;
            const placeholder = {
              packageName,
              account: token,
              access: input.access,
              version: PLACEHOLDER_VERSION,
              description: placeholderDescription(packageName),
            };
            const published = yield* withSecurityKey(
              call,
              packageName,
              `publish ${packageName}'s placeholder`,
              "provision",
              yield* npm.publishPlaceholder({ ...placeholder, maybeOtp }),
              (otp) => Effect.gen(() => npm.publishPlaceholder({ ...placeholder, maybeOtp: Option.some(otp) })),
            );
            if (published.status !== "done") return published;
          }
          const maybeReady = yield* maybeFound(() => ctx.runQuery(internal.resource.packageRecord, { packageName }));
          return yield* ensurePublishers({
            packageName,
            account: token,
            publishers: input.publishers,
            now: Date.now(),
            prepareWrite,
            maybeOtp,
            call,
            pendingAttempts: reservation.publisherAttempts,
            registeredAt: (environment) =>
              pipe(
                maybeReady,
                Option.flatMap(({ trustedPublishers }) => Arr.findFirst(trustedPublishers, (entry) => entry.environment === environment)),
                Option.map(({ registeredAt }) => registeredAt),
              ),
          });
        }),
      );
      if (outcome.status !== "provisioned") return outcome;
      const recorded = yield* run(() =>
        ctx.runMutation(internal.resource.recordProvisioned, {
          ...claim,
          registeredPublishers: outcome.registeredPublishers,
          now: Date.now(),
        }),
      );
      if (!recorded) return (yield* isBoundElsewhere) ? notBoundHere(packageName) : inProgress;
      return { status: "ready" as const, resource: resourceOf({ name: packageName, access: input.access, publishers: outcome.publishers }) };
    });
    return yield* pipe(
      work,
      Effect.ensuring(
        pipe(
          run(() => ctx.runMutation(internal.resource.release, { packageName, holder })),
          Effect.ignore,
        ),
      ),
    );
  });

/** Whether the holder is a code repository and the package is bound to, or reserved for, another. An account's holder is no repository. */
const isAnothers = (ctx: SystemCtx, holder: string, packageName: string): Effect.Effect<boolean, SystemFailure> =>
  Effect.map(
    maybeFound(() => ctx.runQuery(internal.resource.packageOwner, { packageName })),
    (maybeOwner) => Option.exists(Option.all({ owner: maybeOwner, repository: repositoryOf(holder) }), ({ owner, repository }) => owner !== repository),
  );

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
    pipe(
      onNpm(
        Effect.gen(function* () {
          const npm = yield* NpmRegistry;
          const account = parseNpmBlob(blob);
          if (account.token.trim() === "") return yield* Effect.fail({ message: "the npm token is empty" });
          const username = yield* npm.username({ token: account.token });
          return {
            credential: { blob: npmBlob(account), maybeExpiresAt: account.maybeSessionExpiresAt, refreshable: false },
            account: { id: username, name: username },
            covers: Option.isNone(account.maybeSessionExpiresAt) ? [] : EVERY_RESOURCE_TYPE,
          };
        }),
      ),
      Effect.mapError(() => ({ ...failure("npm could not verify the account"), maybeCode: Option.some("npmAccount") })),
    ),

  credentialFor,

  setupSteps: [passkeyStep],

  legacyResources: EVERY_RESOURCE_TYPE,

  /** Ends only a token Jive made for this connection: a token the organization's pipelines also use must outlive it. */
  end: ({ token }) => {
    if (!token.endable) return Effect.void;
    if (Option.isNone(token.maybeSessionExpiresAt))
      return Effect.mapError(
        onRegistry(
          Effect.gen(function* () {
            yield* (yield* NpmRegistry).endToken(token);
          }),
        ),
        ({ message }) => failure(message),
      );
    return Effect.flatMap(
      run(() => endWebSession(token.token, npmRegistryUrl())),
      (ended) => (ended ? Effect.void : Effect.fail(failure("npm could not end the browser session"))),
    );
  },

  // npm issues nothing that can be renewed without a person, so no connection of npm says it is refreshable.
  refresh: () => Effect.fail({ ...failure("an npm connection can't be renewed; connect npm again"), maybeCode: Option.some("notRefreshable") }),

  issue: ({ ctx, caller, grant, job, maybeImmutableIds }) =>
    Effect.gen(function* () {
      if (Option.isSome(maybeImmutableIds)) return pinnedName();
      if (grant.resourceType !== "package" || grant.permission !== "publish") return refused("npm issues a token for publishing a package, and nothing else");
      if (job.step !== "deploy") return refused("only a deploy job gets a token to publish with");
      const maybeEnvironment = Option.fromNullOr(job.environment);
      if (Option.isNone(maybeEnvironment)) return refused("the job names no GitHub Actions environment");
      if (caller.holder !== `repository:${job.repository.id}`) return refused("the caller isn't the job's own code repository");
      const packageName = grant.instance;
      if (!isPackageName(packageName)) return notAName(packageName);
      const maybeRecord = yield* maybeFound(() => ctx.runQuery(internal.resource.packageRecord, { packageName }));
      // The owner of a ready package, or of one still reserved.
      const maybeOwner = yield* maybeFound(() => ctx.runQuery(internal.resource.packageOwner, { packageName }));
      if (Option.exists(maybeOwner, (owner) => owner !== job.repository.id)) return notBoundHere(packageName);
      const maybeIdToken = Option.fromNullOr(job.idToken);
      if (Option.isNone(maybeIdToken)) return refused("the job sent no GitHub ID token for npm (audience npm:registry.npmjs.org)");
      const idToken = maybeIdToken.value;
      const verified = yield* pipe(
        verifyIdToken({
          idToken,
          expected: { repository: { owner: job.repository.owner, name: job.repository.name }, environment: maybeEnvironment.value },
          keys: githubKeySet(Option.getOrElse(Option.fromUndefinedOr(env.GITHUB_ACTIONS_JWKS_URL), () => GITHUB_ACTIONS_JWKS_URL)),
        }),
        Effect.result,
      );
      if (verified._tag === "Failure") return refused(verified.failure.message);
      if (Option.isNone(maybeRecord)) return { status: "unavailable" as const, reason: `${packageName} isn't provisioned for this code repository` };
      const exchanged = yield* onNpm(
        Effect.gen(function* () {
          return yield* (yield* NpmRegistry).exchangeIdToken({ packageName, idToken });
        }),
      );
      return exchanged.status === "exchanged"
        ? { status: "issued" as const, variables: { NPM_TOKEN: exchanged.token }, maybeExpiresAt: Option.some(exchanged.expiresAt) }
        : { status: "unavailable" as const, reason: `npm has no publisher of ${packageName} that trusts this job (it answered ${exchanged.httpStatus})` };
    }),

  resources: {
    /** An npm organization. npm makes one only on its web pages, and has no API to list a person's. */
    organization: {
      create: () => Effect.succeed({ status: "personNeeded" as const, reason: "npm makes an organization only on its own page", url: CREATE_ORGANIZATION_URL }),
      get: ({ id, token, maybeImmutableIds }) =>
        onNpm(
          Effect.gen(function* () {
            if (Option.isSome(maybeImmutableIds)) return { status: "missing" as const };
            const npm = yield* NpmRegistry;
            if (!isOrganizationName(id)) return { status: "missing" as const };
            return (yield* npm.organizationExists({ organization: id, account: token }))
              ? { status: "found" as const, resource: { id, name: id } }
              : { status: "missing" as const };
          }),
        ),
      list: () => Effect.fail(failure("npm has no way to list the organizations of an account")),
      update: ({ id, maybeImmutableIds }) =>
        Effect.succeed(Option.isSome(maybeImmutableIds) ? pinnedName() : { status: "ready" as const, resource: { id, name: id } }),
      remove: ({ id, maybeImmutableIds }) =>
        Effect.succeed(
          Option.isSome(maybeImmutableIds)
            ? pinnedName()
            : {
                status: "personNeeded" as const,
                reason: "npm deletes an organization only on its own page",
                url: `https://www.npmjs.com/settings/${encodeURIComponent(id)}/members`,
              },
        ),
    },
    package: {
      create: (input) =>
        Effect.succeed(
          Option.isSome(input.maybeImmutableIds) ? pinnedName() : refused("npm packages and trusted publishers are configured only through packages.setup"),
        ),
      setup: (input) =>
        Effect.gen(function* () {
          if (Option.isSome(input.maybeImmutableIds)) return pinnedName();
          if (!isAllowedSetupHolder(input.caller.holder)) {
            return refused("only the organization's deploy setup may set up a package");
          }
          const { repository } = input;
          if (repository.provider !== "git-host" || repository.resourceType !== "repository") {
            return refused('packages.setup requires a "git-host" "repository" resource reference');
          }
          const maybeSystem = Option.fromUndefinedOr(repository.system);
          if (Option.isSome(maybeSystem) && maybeSystem.value !== "github") {
            return refused("npm trusted publishing supports only GitHub repositories");
          }
          const maybeRepoName = githubRepositoryOf(repository.id);
          if (Option.isNone(maybeRepoName)) {
            return refused(`${JSON.stringify(repository.id)} isn't a GitHub repository name`);
          }
          const maybeParts = Option.fromUndefinedOr(repository.parts);
          if (Option.isSome(maybeParts) && !partsMatchRepository(maybeParts.value, maybeRepoName.value)) {
            return refused("the repository reference parts don't match its id");
          }
          const maybeImmutableId = Option.fromUndefinedOr(repository.immutableId);
          if (Option.isNone(maybeImmutableId) || !REPOSITORY_IMMUTABLE_ID.test(maybeImmutableId.value)) {
            return refused("packages.setup requires the repository's lasting numeric immutableId");
          }
          const codeRepositoryId = maybeImmutableId.value;
          const access = Option.getOrElse(Option.fromUndefinedOr(input.access), () => "public" as const);
          const workflowFile = Option.getOrElse(Option.fromUndefinedOr(input.workflowFile), () => PIPELINE_WORKFLOW_FILE);
          if (workflowFile.trim() === "" || workflowFile !== workflowFile.trim() || workflowFile.includes("/") || workflowFile.includes("\\")) {
            return refused("a publisher needs a workflow file name");
          }
          const environment = Option.getOrElse(Option.fromUndefinedOr(input.environment), () => DEFAULT_PUBLISH_ENVIRONMENT);
          if (environment.trim() === "" || environment !== environment.trim()) {
            return refused("a publisher needs the GitHub Actions environment the job publishes from");
          }
          return yield* provisionForRepository(input, {
            codeRepositoryId,
            packageName: input.id,
            access,
            publishers: [{ repository: maybeRepoName.value, workflowFile, environment }],
          });
        }),
      get: ({ id, token, caller, ctx, maybeImmutableIds }) =>
        Effect.gen(function* () {
          if (Option.isSome(maybeImmutableIds)) return { status: "missing" as const };
          if (!isPackageName(id)) return { status: "missing" as const };
          if (yield* isAnothers(ctx, caller.holder, id)) return { status: "missing" as const };
          return yield* onNpm(
            Effect.gen(function* () {
              const npm = yield* NpmRegistry;
              if (Option.isNone(yield* npm.maintainers(id))) return { status: "missing" as const };
              const publishers = knownPublishers(yield* npm.listTrustedPublishers({ packageName: id, account: token }));
              const access = yield* npm.access({ packageName: id, account: token });
              return { status: "found" as const, resource: resourceOf({ name: id, access, publishers }) };
            }),
          );
        }),
      // npm lists packages by organization without their publishers, so those are read by `get`, one package at a time.
      list: ({ parent, token, caller }) =>
        onNpm(
          Effect.gen(function* () {
            if (!caller.holder.startsWith("account:") || caller.holder.length === "account:".length) {
              return yield* Effect.fail(failure("only an account holder with a grant may list an npm scope"));
            }
            if (!parent.scope.startsWith("@")) return yield* Effect.fail(failure("npm cannot list unscoped packages"));
            const organization = parent.scope.slice(1);
            if (!isOrganizationName(organization)) return yield* Effect.fail(failure("that isn't a name npm gives an organization"));
            const names = yield* (yield* NpmRegistry).packagesOf({ organization, account: token });
            return names
              .filter((name) => name.startsWith(parent.scope + "/") && isPackageName(name))
              .map((name) => resourceOf({ name, access: "public", publishers: [] }));
          }),
        ),
      update: (input) =>
        Effect.gen(function* () {
          const { id, changes, ctx, caller, token } = input;
          if (Option.isSome(input.maybeImmutableIds)) return pinnedName();
          if (!isPackageName(id)) return notAName(id);
          if (Option.isSome(Option.fromUndefinedOr(changes.publishers))) {
            return refused("trusted publishers are configured only through packages.setup");
          }
          const maybeRecord = yield* maybeFound(() => ctx.runQuery(internal.resource.packageRecord, { packageName: id }));
          const maybeRepository = repositoryOf(caller.holder);
          if (Option.isNone(maybeRecord) || Option.isNone(maybeRepository)) return { status: "missing" as const };
          if (maybeRecord.value.codeRepositoryId !== maybeRepository.value) return notBoundHere(id);
          const maybeAccess = Option.fromUndefinedOr(changes.access);
          if (Option.isSome(maybeAccess)) {
            const access = maybeAccess.value;
            const resumed = yield* resumePasskey(input, id, "access");
            if (resumed._tag === "Waiting") return resumed.approval;
            const changed = yield* onNpm(
              Effect.gen(function* () {
                const npm = yield* NpmRegistry;
                return yield* withSecurityKey(
                  input,
                  id,
                  `change the access of ${id}`,
                  "access",
                  yield* npm.setAccess({ packageName: id, account: token, access, maybeOtp: resumed.maybeOtp }),
                  (otp) => Effect.gen(() => npm.setAccess({ packageName: id, account: token, access, maybeOtp: Option.some(otp) })),
                );
              }),
            );
            if (changed.status !== "done") return changed;
          }
          const current = Option.isSome(maybeAccess)
            ? maybeAccess.value
            : yield* onNpm(
                Effect.gen(function* () {
                  return yield* (yield* NpmRegistry).access({ packageName: id, account: token });
                }),
              );
          const known = knownPublishers(
            yield* onNpm(
              Effect.gen(function* () {
                return yield* (yield* NpmRegistry).listTrustedPublishers({ packageName: id, account: token });
              }),
            ),
          );
          return { status: "ready" as const, resource: resourceOf({ name: id, access: current, publishers: known }) };
        }),
      // Unpublishes every version. npm's policy decides whether the package can go, and a refusal is never retried here.
      remove: (call) =>
        Effect.gen(function* () {
          const { id, ctx, caller, token, maybeImmutableIds } = call;
          if (Option.isSome(maybeImmutableIds)) return pinnedName();
          if (!isPackageName(id)) return notAName(id);
          if (yield* isAnothers(ctx, caller.holder, id)) return notBoundHere(id);
          // The package's claim keeps a removal from running beside its provisioning or another removal.
          const holder = crypto.randomUUID();
          const claimed = yield* run(() => ctx.runMutation(internal.resource.claim, { packageName: id, holder, expiresInMs: CLAIM_MS }));
          if (!claimed) return refused(`another call is changing ${id}; remove it again in ${RETRY_AFTER_SECONDS} seconds`);
          const work = Effect.gen(function* () {
            const resumed = yield* resumePasskey(call, id, "remove");
            if (resumed._tag === "Waiting") return personNeededFor(resumed.approval);
            const outcome = yield* onNpm(
              Effect.gen(function* () {
                const npm = yield* NpmRegistry;
                return yield* withSecurityKey(
                  call,
                  id,
                  `unpublish ${id}`,
                  "remove",
                  yield* npm.unpublish({ packageName: id, account: token, maybeOtp: resumed.maybeOtp }),
                  (otp) => Effect.gen(() => npm.unpublish({ packageName: id, account: token, maybeOtp: Option.some(otp) })),
                );
              }),
            );
            if (outcome.status === "passkeyApproval") return personNeededFor(outcome);
            const unpublished = outcome.value;
            if (unpublished.status === "refusedByPolicy") return keptByPolicy(id, unpublished.criteria);
            // npm no longer has the package, so nothing this component keeps about it holds.
            yield* run(() => ctx.runMutation(internal.resource.forgetPackage, { packageName: id, holder }));
            return unpublished.status === "unpublished" ? { status: "removed" as const } : { status: "missing" as const };
          });
          return yield* pipe(
            work,
            Effect.ensuring(
              pipe(
                run(() => ctx.runMutation(internal.resource.release, { packageName: id, holder })),
                Effect.ignore,
              ),
            ),
          );
        }),
    },
  },
};
