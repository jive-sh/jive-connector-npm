import { v } from "convex/values";
import { Array as Arr, Data, Effect, Option, Record, Schema } from "effect";
import { openCredential, sealCredential } from "jive-abstract-connector";
import { NPM_RP_ID } from "../npmSecurityKey";
import { PIPELINE_WORKFLOW_FILE } from "../oidc";
import { api, internal } from "./_generated/api";
import type { Doc } from "./_generated/dataModel";
import { action, env, internalAction, type ActionCtx } from "./_generated/server";
import { npmRegistryLayer } from "./npm/impl";
import { NpmRegistry } from "./npm/interface";
import { passkeyAccepted, submitOrgPasskey, type SubmitOrgPasskeyResult } from "./npm/orgPasskey";
import { registryUrlOf } from "./npm/registryUrl";
import { beginWebLogin, endWebSession, pollWebApproval, pollWebLogin, webApprovalOf } from "./npm/webLogin";
import { PLACEHOLDER_VERSION, placeholderDescription } from "./placeholder";
import { trustSetupArgs, trustSetupReply, trustTarget, type TrustSetupReply, type TrustTarget } from "./trustState";
import type { Account } from "./validators";

const TTL = 15 * 60_000;
const POLL_MS = 2000;
const LOGIN_POLL_MS = 5000;
const npmRegistryUrl = (): string =>
  Option.getOrThrowWith(registryUrlOf(Option.fromUndefinedOr(env.NPM_REGISTRY_URL)), () => new Error("The npm registry URL is unavailable."));
const npm = <A, E>(effect: Effect.Effect<A, E, NpmRegistry>) => Effect.runPromise(Effect.provide(effect, npmRegistryLayer(npmRegistryUrl())));

/** Where an approval session is, as it is sealed between calls. A session started by the version before reads the same. */
const StateText = Schema.fromJsonString(
  Schema.Union([
    Schema.Struct({
      kind: Schema.Literal("login"),
      page: Schema.String,
      login: Schema.String,
      notBefore: Schema.Number,
      securityKeyAttempted: Schema.OptionFromOptionalKey(Schema.Boolean),
    }),
    Schema.Struct({
      kind: Schema.Literal("trust"),
      token: Schema.String,
      index: Schema.Number,
      phase: Schema.Literals(["placeholder", "inspect", "add", "verify"]),
      notBefore: Schema.Number,
      /** npm's page this waits on, and where the registry says how that went. */
      approval: Schema.OptionFromOptionalKey(Schema.Struct({ page: Schema.String, poll: Schema.String })),
    }),
  ]),
);
type State = typeof StateText.Type;
type Phase = Extract<State, { kind: "trust" }>["phase"];
const encodeState = Schema.encodeSync(StateText);
type RequestRow = Doc<"trustRequests">;
const requestArgs = { ...trustSetupArgs, requestId: v.id("trustRequests") };

const refused = (reason: string): TrustSetupReply => ({ status: "refused", reason });
const working = (row: RequestRow, pollAfterMs = POLL_MS): TrustSetupReply => ({
  status: "working",
  requestId: row._id,
  account: row.account,
  count: row.targets.length,
  pollAfterMs,
});
const waiting = (row: RequestRow, state: State, page: string): TrustSetupReply => ({
  status: "waiting",
  requestId: row._id,
  account: row.account,
  count: row.targets.length,
  url: page,
  pollAfterMs: Math.max(POLL_MS, state.notBefore - Date.now()),
});

const binding = (input: Pick<RequestRow, "organization" | "owner" | "connection" | "expiresAt" | "firstRelease">) =>
  JSON.stringify([
    "npm-trust",
    input.organization,
    input.owner,
    input.connection,
    input.expiresAt,
    ...(Option.isSome(Option.fromUndefinedOr(input.firstRelease)) ? ["first-release"] : []),
  ]);

async function saveState(ctx: ActionCtx, row: RequestRow, leaseId: string, state: State): Promise<TrustSetupReply> {
  const secret = await sealCredential(Option.fromUndefinedOr(env.CONNECTION_KEY), encodeState(state), binding(row));
  if (typeof secret === "string") return refused("The npm approval session could not be saved.");
  if (!(await ctx.runMutation(internal.trustData.save, { requestId: row._id, leaseId, secret }))) return refused("The npm approval session ended.");
  const maybePage = state.kind === "login" ? Option.some(state.page) : Option.map(state.approval, ({ page }) => page);
  return Option.match(maybePage, { onNone: () => working(row), onSome: (page) => waiting(row, state, page) });
}

/** The sealed state, or none when it can't be opened or read. */
async function stateOf(row: RequestRow): Promise<Option.Option<State>> {
  const opened = await openCredential(Option.fromUndefinedOr(env.CONNECTION_KEY), row.secret, binding(row));
  return typeof opened === "string" ? Option.none() : Schema.decodeUnknownOption(StateText)(opened.plaintext);
}

async function revoke(token: string) {
  await endWebSession(token, npmRegistryUrl()).catch(() => false);
}

/** Ends npm's session, once the person signed in to one. */
async function revokeSession(maybeState: Option.Option<State>) {
  if (Option.isSome(maybeState) && maybeState.value.kind === "trust") await revoke(maybeState.value.token);
}

async function end(ctx: ActionCtx, row: RequestRow, leaseId: string, maybeState: Option.Option<State>) {
  const maybeRemoved = Option.fromNullishOr(await ctx.runMutation(internal.trustData.remove, { requestId: row._id, leaseId }));
  if (Option.isSome(maybeRemoved)) await revokeSession(maybeState);
}

export const expire = internalAction({
  args: { requestId: v.id("trustRequests") },
  handler: async (ctx, { requestId }): Promise<void> => {
    const maybeRow = Option.fromNullishOr(await ctx.runMutation(internal.trustData.remove, { requestId }));
    if (Option.isSome(maybeRow)) await revokeSession(await stateOf(maybeRow.value));
  },
});

export const start = action({
  args: { ...trustSetupArgs, targets: v.array(trustTarget) },
  returns: trustSetupReply,
  handler: async (ctx, args): Promise<TrustSetupReply> => {
    if (
      args.targets.length === 0 ||
      args.targets.length > 80 ||
      (Option.isSome(Option.fromUndefinedOr(args.firstRelease)) && args.targets.length !== 1) ||
      new Set(args.targets.map(({ packageName }) => packageName)).size !== args.targets.length
    )
      return refused("The npm package list changed. Try again.");
    const { targets, ...identity } = args;
    const maybePrior = Option.fromNullishOr(await ctx.runQuery(api.trustData.active, identity));
    const maybeAccount = Option.fromNullishOr(
      await ctx.runQuery(internal.trustData.connectedAccount, { organization: args.organization, connection: args.connection }),
    );
    if (Option.isNone(maybeAccount)) return refused("The npm account is no longer connected.");
    const account = maybeAccount.value;
    if (Option.isSome(maybePrior)) {
      const prior = maybePrior.value;
      // A request still waiting for its npm sign-in is replaced: npm forgets such a login after 5 minutes, so its link may be dead.
      const leaseId = crypto.randomUUID();
      const maybeClaimed = Option.fromNullishOr(await ctx.runMutation(internal.trustData.lock, { ...identity, requestId: prior, leaseId }));
      if (Option.isSome(maybeClaimed)) {
        const claimed = maybeClaimed.value;
        if (!claimed.locked) return { status: "working", requestId: prior, account: account.name, count: targets.length, pollAfterMs: POLL_MS };
        const maybeState = await stateOf(claimed.row);
        if (Option.isSome(maybeState) && maybeState.value.kind === "trust") return saveState(ctx, claimed.row, leaseId, maybeState.value);
        await end(ctx, claimed.row, leaseId, maybeState);
      }
    }
    const maybeLogin = await beginWebLogin(npmRegistryUrl()).catch(() => Option.none());
    const maybePage = Option.flatMap(maybeLogin, (login) => login.maybeVerificationUrlComplete);
    if (Option.isNone(maybeLogin) || Option.isNone(maybePage)) return refused("npm could not start the approval session.");
    const pending = { ...args, account: account.name, expiresAt: Date.now() + TTL };
    const state: State = {
      kind: "login",
      page: maybePage.value,
      login: maybeLogin.value.deviceCode,
      notBefore: Date.now() + LOGIN_POLL_MS,
      securityKeyAttempted: Option.none(),
    };
    const secret = await sealCredential(Option.fromUndefinedOr(env.CONNECTION_KEY), encodeState(state), binding(pending));
    if (typeof secret === "string") return refused("The npm approval session could not be saved.");
    const maybeRequestId = Option.fromNullishOr(await ctx.runMutation(internal.trustData.install, { ...pending, secret }));
    if (Option.isNone(maybeRequestId)) return refused("An npm approval is already in progress or its grants changed.");
    const requestId = maybeRequestId.value;
    await ctx.scheduler.runAfter(TTL + 75_000, internal.trustSetup.expire, { requestId });
    return { status: "waiting", requestId, account: account.name, count: targets.length, url: state.page, pollAfterMs: LOGIN_POLL_MS };
  },
});

const publisher = (target: TrustTarget) => ({
  provider: "github" as const,
  repository: target.repository,
  workflowFile: PIPELINE_WORKFLOW_FILE,
  environment: target.environment,
});

const answerPage = (ctx: ActionCtx, { organization }: Pick<RequestRow, "organization">, pageUrl: string): Promise<SubmitOrgPasskeyResult> =>
  submitOrgPasskey(ctx, { organization, pageUrl, maybeCredentialId: Option.none() }).catch(() => ({
    submitted: false,
    reason: "the organization's passkey could not answer npm",
  }));

/** What one step of a request came to at npm. */
type StepAnswer = Data.TaggedEnum<{
  Done: {};
  /** npm didn't list the publisher the step looked for. */
  NotListed: {};
  /** Another call holds the package. */
  Retry: {};
  /** The package is published outside this repository's reservation. */
  Refused: {};
  /** npm wants its security key first. */
  SecondFactor: { readonly pageUrl: string; readonly resultUrl: string };
}>;
const StepAnswer = Data.taggedEnum<StepAnswer>();

async function publishPlaceholder(
  ctx: ActionCtx,
  target: TrustTarget,
  account: Account,
  username: string,
  maybeOtp: Option.Option<string>,
): Promise<StepAnswer> {
  const { packageName, repositoryId: codeRepositoryId } = target;
  const claim = { packageName, codeRepositoryId, holder: crypto.randomUUID() };
  if (!(await ctx.runMutation(internal.resource.claim, { packageName, holder: claim.holder, expiresInMs: 75_000 }))) {
    return StepAnswer.Retry();
  }
  try {
    const maybeMaintainers = await npm(
      Effect.gen(function* () {
        return yield* (yield* NpmRegistry).maintainers(packageName);
      }),
    );
    if (Option.isSome(maybeMaintainers)) {
      // A previous call may have published before its reply was recorded. Resume only our reservation.
      const maybeBound = Option.fromNullishOr(await ctx.runQuery(internal.resource.packageOwner, { packageName }));
      return Option.contains(maybeBound, codeRepositoryId) && maybeMaintainers.value.some((name) => name.toLowerCase() === username.toLowerCase())
        ? StepAnswer.Done()
        : StepAnswer.Refused();
    }
    const reserved = await ctx.runMutation(internal.resource.reservePackage, claim);
    if (reserved === "boundElsewhere") return StepAnswer.Refused();
    if (reserved === "claimLost" || !(await ctx.runMutation(internal.resource.prepareWrite, claim))) return StepAnswer.Retry();
    const published = await npm(
      Effect.gen(function* () {
        return yield* (yield* NpmRegistry).publishPlaceholder({
          packageName,
          account,
          access: "public",
          version: PLACEHOLDER_VERSION,
          description: placeholderDescription(packageName),
          maybeOtp,
        });
      }),
    );
    return published.status === "done" ? StepAnswer.Done() : StepAnswer.SecondFactor(published);
  } finally {
    await ctx.runMutation(internal.resource.release, { packageName, holder: claim.holder });
  }
}

async function resume(ctx: ActionCtx, row: RequestRow, leaseId: string, state: State, permitted: TrustTarget[]): Promise<TrustSetupReply> {
  const stop = async (reason: string) => {
    await end(ctx, row, leaseId, Option.some(state));
    return refused(reason);
  };
  if (Date.now() < state.notBefore) return saveState(ctx, row, leaseId, state);
  if (state.kind === "login") {
    let current = state;
    if (!Option.contains(current.securityKeyAttempted, true)) {
      await answerPage(ctx, row, current.page);
      current = { ...current, securityKeyAttempted: Option.some(true) };
    }
    const login = await pollWebLogin(current.login, npmRegistryUrl());
    if (login.status === "expired") return stop("The npm sign-in link expired. Start again to get a new link.");
    if (login.status === "pending") return saveState(ctx, row, leaseId, { ...current, notBefore: Date.now() + LOGIN_POLL_MS + login.extraMs });
    const maybeName = await npm(
      Effect.option(
        Effect.gen(function* () {
          return yield* (yield* NpmRegistry).username({ token: login.token });
        }),
      ),
    );
    if (!Option.exists(maybeName, (name) => name.toLowerCase() === row.account.toLowerCase())) {
      await revoke(login.token);
      return stop("Sign in to the npm account shown in Connectors.");
    }
    return saveState(ctx, row, leaseId, {
      kind: "trust",
      token: login.token,
      index: 0,
      phase: Option.isSome(Option.fromUndefinedOr(row.firstRelease)) ? "placeholder" : "inspect",
      notBefore: Date.now(),
      approval: Option.none(),
    });
  }
  const maybeTarget = Arr.get(row.targets, state.index);
  if (Option.isNone(maybeTarget)) {
    await end(ctx, row, leaseId, Option.some(state));
    return { status: "done" };
  }
  const target = maybeTarget.value;
  if (
    !permitted.some(
      (allowed) =>
        allowed.packageName === target.packageName &&
        allowed.repositoryId === target.repositoryId &&
        allowed.repository.owner === target.repository.owner &&
        allowed.repository.name === target.repository.name &&
        allowed.environment === target.environment,
    )
  )
    return stop("The npm package list changed. Try again.");
  const eligible = await ctx.runQuery(api.trustData.targets, { organization: row.organization, connection: row.connection, targets: [target] });
  if (eligible.length !== 1) return stop("The npm publish grant changed. Try again.");
  const account = { token: state.token };
  let maybeOtp = Option.none<string>();
  if (Option.isSome(state.approval)) {
    const result = await pollWebApproval(state.approval.value.poll, npmRegistryUrl());
    if (result.status === "pending") return saveState(ctx, row, leaseId, { ...state, notBefore: Date.now() + LOGIN_POLL_MS });
    if (result.status === "expired") return stop("The npm approval link expired. Start again to get a new link.");
    maybeOtp = Option.some(result.otp);
  }
  const ask = (maybeOneTime: Option.Option<string>): Promise<StepAnswer> => {
    if (state.phase === "placeholder") return publishPlaceholder(ctx, target, account, row.account, maybeOneTime);
    return npm(
      Effect.gen(function* () {
        const service = yield* NpmRegistry;
        const input = { packageName: target.packageName, claims: publisher(target), account, maybeOtp: maybeOneTime };
        const answer = yield* state.phase === "add" ? service.addTrustedPublisher(input) : service.hasTrustedPublisher(input);
        if (answer.status === "secondFactorRequired") return StepAnswer.SecondFactor(answer);
        return answer.value === false ? StepAnswer.NotListed() : StepAnswer.Done();
      }),
    );
  };
  // An add is always followed by a fresh read of the exact tuple and direct-publish permission.
  let result = await ask(maybeOtp);
  const again = (phase: Phase, index = state.index) =>
    saveState(ctx, row, leaseId, { ...state, phase, index, approval: Option.none(), notBefore: Date.now() + POLL_MS });
  if (result._tag === "SecondFactor") {
    const maybeApproval = webApprovalOf(result.pageUrl, result.resultUrl, npmRegistryUrl());
    if (Option.isNone(maybeApproval)) return stop("npm returned an unsupported approval step.");
    const approval = maybeApproval.value;
    const signed = await answerPage(ctx, row, approval.page);
    if (signed.submitted) {
      const polled = await pollWebApproval(approval.poll, npmRegistryUrl());
      if (polled.status === "approved") {
        await passkeyAccepted(ctx, { organization: row.organization, connection: row.connection, credentialId: signed.credentialId });
        result = await ask(Option.some(polled.otp));
      }
    }
    if (result._tag === "SecondFactor") {
      const maybePasskeyId = Option.fromNullishOr(await ctx.runQuery(internal.passkeyReference.forOrganization, { organization: row.organization }));
      const reply = await saveState(ctx, row, leaseId, { ...state, approval: Option.some(approval), notBefore: Date.now() + LOGIN_POLL_MS });
      return reply.status === "waiting" ? { ...reply, rpId: NPM_RP_ID, ...Record.getSomes({ passkeyId: maybePasskeyId }) } : reply;
    }
  }
  if (result._tag === "Refused") return stop("That npm package already exists outside this repository's reservation.");
  if (result._tag === "Retry") return again(state.phase);
  if (state.phase === "placeholder") return again("inspect");
  if (state.phase === "add") return again("verify");
  if (result._tag === "NotListed") return state.phase === "verify" ? stop("npm did not confirm the trusted publisher.") : again("add");
  if (!(await ctx.runMutation(internal.trustData.record, { requestId: row._id, leaseId, target }))) return stop("The npm publish grant changed. Try again.");
  return again("inspect", state.index + 1);
}

export const poll = action({
  args: { ...requestArgs, permitted: v.array(trustTarget) },
  returns: trustSetupReply,
  handler: async (ctx, { permitted, ...args }): Promise<TrustSetupReply> => {
    const leaseId = crypto.randomUUID();
    const maybeClaimed = Option.fromNullishOr(await ctx.runMutation(internal.trustData.lock, { ...args, leaseId }));
    if (Option.isNone(maybeClaimed)) return refused("This npm approval already ended. Start again to get a new link.");
    const claimed = maybeClaimed.value;
    if (!claimed.locked) return { status: "working", requestId: args.requestId, account: claimed.account, count: claimed.count, pollAfterMs: POLL_MS };
    const { row } = claimed;
    const maybeState = await stateOf(row);
    if (Option.isNone(maybeState)) {
      await end(ctx, row, leaseId, maybeState);
      return refused("The npm approval session could not be read.");
    }
    try {
      return await resume(ctx, row, leaseId, maybeState.value, permitted);
    } catch {
      await end(ctx, row, leaseId, maybeState);
      return refused("npm could not verify trusted publishing. Try again.");
    }
  },
});

export const cancel = action({
  args: requestArgs,
  returns: v.boolean(),
  handler: async (ctx, args): Promise<boolean> => {
    const leaseId = crypto.randomUUID();
    const maybeClaimed = Option.fromNullishOr(await ctx.runMutation(internal.trustData.lock, { ...args, leaseId }));
    if (Option.isNone(maybeClaimed)) return true;
    const claimed = maybeClaimed.value;
    if (!claimed.locked) return false;
    await end(ctx, claimed.row, leaseId, await stateOf(claimed.row));
    return true;
  },
});
