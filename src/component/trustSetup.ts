import { v } from "convex/values";
import { Effect, Option } from "effect";
import { openCredential, sealCredential } from "jive-abstract-connector";
import { NPM_RP_ID } from "../npmSecurityKey";
import { PIPELINE_WORKFLOW_FILE } from "../oidc";
import { api, internal } from "./_generated/api";
import type { Doc, Id } from "./_generated/dataModel";
import { action, env, internalAction, type ActionCtx } from "./_generated/server";
import { npmRegistryLayer } from "./npm/impl";
import { NpmRegistry, type SecondFactorRequired } from "./npm/interface";
import { passkeyAccepted, submitOrgPasskey, type SubmitOrgPasskeyResult } from "./npm/orgPasskey";
import { beginWebLogin, endWebSession, pollWebApproval, pollWebLogin, webApproval } from "./npm/webLogin";
import { PLACEHOLDER_VERSION, placeholderDescription } from "./placeholder";
import { trustSetupArgs, trustSetupReply, trustTarget, type TrustSetupReply, type TrustTarget } from "./trustState";
import type { Account } from "./validators";

const TTL = 15 * 60_000;
const POLL_MS = 2000;
const LOGIN_POLL_MS = 5000;
const registry = () => env.NPM_REGISTRY_URL ?? "https://registry.npmjs.org";
const npm = <A, E>(effect: Effect.Effect<A, E, NpmRegistry>) =>
  Effect.runPromise(effect.pipe(Effect.provide(npmRegistryLayer(registry()))));

type Phase = "placeholder" | "inspect" | "add" | "verify";
type State =
  | { kind: "login"; page: string; login: string; notBefore: number; securityKeyAttempted?: boolean }
  | { kind: "trust"; token: string; index: number; phase: Phase; notBefore: number; approval?: { page: string; poll: string } };
type RequestRow = Doc<"trustRequests">;
const requestArgs = { ...trustSetupArgs, requestId: v.id("trustRequests") };

const refused = (reason: string): TrustSetupReply => ({ status: "refused", reason });
const working = (row: RequestRow, pollAfterMs = POLL_MS): TrustSetupReply =>
  ({ status: "working", requestId: row._id, account: row.account, count: row.targets.length, pollAfterMs });
const waiting = (row: RequestRow, state: State, page: string): TrustSetupReply =>
  ({ status: "waiting", requestId: row._id, account: row.account, count: row.targets.length, url: page,
    pollAfterMs: Math.max(POLL_MS, state.notBefore - Date.now()) });

const binding = (input: Pick<RequestRow, "organization" | "owner" | "connection" | "expiresAt" | "firstRelease">) =>
  JSON.stringify(["npm-trust", input.organization, input.owner, input.connection, input.expiresAt,
    ...(input.firstRelease ? ["first-release"] : [])]);

async function saveState(ctx: ActionCtx, row: RequestRow, leaseId: string, state: State): Promise<TrustSetupReply> {
  const secret = await sealCredential(Option.fromUndefinedOr(env.CONNECTION_KEY), JSON.stringify(state), binding(row));
  if (typeof secret === "string") return refused("The npm approval session could not be saved.");
  if (!await ctx.runMutation(internal.trustData.save, { requestId: row._id, leaseId, secret })) return refused("The npm approval session ended.");
  const page = state.kind === "login" ? state.page : state.approval?.page;
  return page === undefined ? working(row) : waiting(row, state, page);
}

async function readState(row: RequestRow): Promise<State | null> {
  const opened = await openCredential(Option.fromUndefinedOr(env.CONNECTION_KEY), row.secret, binding(row));
  return typeof opened === "string" ? null : JSON.parse(opened.plaintext) as State;
}

async function revoke(token: string) {
  await endWebSession(token, registry()).catch(() => false);
}

async function end(ctx: ActionCtx, row: RequestRow, leaseId: string, state: State | null) {
  const removed = await ctx.runMutation(internal.trustData.remove, { requestId: row._id, leaseId });
  if (removed !== null && state?.kind === "trust") await revoke(state.token);
}

export const expire = internalAction({
  args: { requestId: v.id("trustRequests") },
  handler: async (ctx, { requestId }): Promise<null> => {
    const row = await ctx.runMutation(internal.trustData.remove, { requestId });
    if (row !== null) {
      const state = await readState(row);
      if (state?.kind === "trust") await revoke(state.token);
    }
    return null;
  },
});

export const start = action({
  args: { ...trustSetupArgs, targets: v.array(trustTarget) },
  returns: trustSetupReply,
  handler: async (ctx, args): Promise<TrustSetupReply> => {
    if (args.targets.length === 0 || args.targets.length > 80 || (args.firstRelease && args.targets.length !== 1) ||
      new Set(args.targets.map(({ packageName }) => packageName)).size !== args.targets.length) return refused("The npm package list changed. Try again.");
    const { targets, ...identity } = args;
    const prior = await ctx.runQuery(api.trustData.active, identity);
    const account = await ctx.runQuery(internal.trustData.connectedAccount, { organization: args.organization, connection: args.connection });
    if (account === null) return refused("The npm account is no longer connected.");
    if (prior !== null) {
      // A request still waiting for its npm sign-in is replaced: npm forgets such a login after 5 minutes, so its link may be dead.
      const leaseId = crypto.randomUUID();
      const claimed = await ctx.runMutation(internal.trustData.lock, { ...identity, requestId: prior, leaseId });
      if (claimed !== null && !claimed.locked) return { status: "working", requestId: prior, account: account.name, count: targets.length, pollAfterMs: POLL_MS };
      if (claimed !== null) {
        const state = await readState(claimed.row);
        if (state?.kind === "trust") return saveState(ctx, claimed.row, leaseId, state);
        await end(ctx, claimed.row, leaseId, state);
      }
    }
    const maybeLogin = await beginWebLogin(registry()).catch(() => Option.none());
    const maybePage = Option.flatMap(maybeLogin, (login) => login.maybeVerificationUrlComplete);
    if (Option.isNone(maybeLogin) || Option.isNone(maybePage)) return refused("npm could not start the approval session.");
    const pending = { ...args, account: account.name, expiresAt: Date.now() + TTL };
    const state: State = { kind: "login", page: maybePage.value, login: maybeLogin.value.deviceCode, notBefore: Date.now() + LOGIN_POLL_MS };
    const secret = await sealCredential(Option.fromUndefinedOr(env.CONNECTION_KEY), JSON.stringify(state), binding(pending));
    if (typeof secret === "string") return refused("The npm approval session could not be saved.");
    const requestId = await ctx.runMutation(internal.trustData.install, { ...pending, secret });
    if (requestId === null) return refused("An npm approval is already in progress or its grants changed.");
    await ctx.scheduler.runAfter(TTL + 75_000, internal.trustSetup.expire, { requestId });
    return { status: "waiting", requestId, account: account.name, count: targets.length, url: state.page, pollAfterMs: LOGIN_POLL_MS };
  },
});

const publisher = (target: TrustTarget) =>
  ({ provider: "github" as const, repository: target.repository, workflowFile: PIPELINE_WORKFLOW_FILE, environment: target.environment });

const answerPage = (ctx: ActionCtx, { organization }: Pick<RequestRow, "organization">, pageUrl: string): Promise<SubmitOrgPasskeyResult> =>
  submitOrgPasskey(ctx, { organization, pageUrl, maybeCredentialId: Option.none() })
    .catch(() => ({ submitted: false, reason: "the organization's passkey could not answer npm" }));

async function publishPlaceholder(ctx: ActionCtx, target: TrustTarget, account: Account, username: string, otp?: string) {
  const { packageName, repositoryId: codeRepositoryId } = target;
  const claim = { packageName, codeRepositoryId, holder: crypto.randomUUID() };
  if (!await ctx.runMutation(internal.resource.claim, { packageName, holder: claim.holder, expiresInMs: 75_000 })) {
    return { status: "retry" as const };
  }
  try {
    const maintainers = await npm(Effect.gen(function* () {
      return yield* (yield* NpmRegistry).maintainers(packageName);
    }));
    if (Option.isSome(maintainers)) {
      // A previous call may have published before its reply was recorded. Resume only our reservation.
      const bound = await ctx.runQuery(internal.resource.packageOwner, { packageName });
      return bound === codeRepositoryId && maintainers.value.some((name) => name.toLowerCase() === username.toLowerCase())
        ? { status: "done" as const }
        : { status: "refused" as const };
    }
    const reserved = await ctx.runMutation(internal.resource.reservePackage, claim);
    if (reserved === "boundElsewhere") return { status: "refused" as const };
    if (reserved === "claimLost" || !await ctx.runMutation(internal.resource.prepareWrite, claim)) return { status: "retry" as const };
    return await npm(Effect.gen(function* () {
      return yield* (yield* NpmRegistry).publishPlaceholder({
        packageName, account, access: "public", version: PLACEHOLDER_VERSION, description: placeholderDescription(packageName), otp,
      });
    }));
  } finally {
    await ctx.runMutation(internal.resource.release, { packageName, holder: claim.holder });
  }
}

async function resume(
  ctx: ActionCtx,
  row: RequestRow,
  leaseId: string,
  state: State,
  permitted: TrustTarget[],
): Promise<TrustSetupReply> {
  const stop = async (reason: string) => {
    await end(ctx, row, leaseId, state);
    return refused(reason);
  };
  if (Date.now() < state.notBefore) return saveState(ctx, row, leaseId, state);
  if (state.kind === "login") {
    let current = state;
    if (current.securityKeyAttempted !== true) {
      await answerPage(ctx, row, current.page);
      current = { ...current, securityKeyAttempted: true };
    }
    const login = await pollWebLogin(current.login, registry());
    if (login.status === "expired") return stop("The npm sign-in link expired. Start again to get a new link.");
    if (login.status === "pending") return saveState(ctx, row, leaseId, { ...current, notBefore: Date.now() + LOGIN_POLL_MS + login.extraMs });
    const name = await npm(Effect.gen(function* () { return yield* (yield* NpmRegistry).username({ token: login.token }); })).catch(() => null);
    if (name?.toLowerCase() !== row.account.toLowerCase()) {
      await revoke(login.token);
      return stop("Sign in to the npm account shown in Connectors.");
    }
    return saveState(ctx, row, leaseId, { kind: "trust", token: login.token, index: 0,
      phase: row.firstRelease ? "placeholder" : "inspect", notBefore: Date.now() });
  }
  const target = row.targets[state.index];
  if (target === undefined) {
    await end(ctx, row, leaseId, state);
    return { status: "done" };
  }
  if (!permitted.some((allowed) => allowed.packageName === target.packageName && allowed.repositoryId === target.repositoryId &&
    allowed.repository.owner === target.repository.owner && allowed.repository.name === target.repository.name &&
    allowed.environment === target.environment)) return stop("The npm package list changed. Try again.");
  const eligible = await ctx.runQuery(api.trustData.targets, { organization: row.organization, connection: row.connection, targets: [target] });
  if (eligible.length !== 1) return stop("The npm publish grant changed. Try again.");
  const account = { token: state.token };
  let otp: string | undefined;
  if (state.approval !== undefined) {
    const result = await pollWebApproval(state.approval.poll, registry());
    if (result.status === "pending") return saveState(ctx, row, leaseId, { ...state, notBefore: Date.now() + LOGIN_POLL_MS });
    if (result.status === "expired") return stop("The npm approval link expired. Start again to get a new link.");
    otp = result.otp;
  }
  const ask = (oneTime?: string) => {
    if (state.phase === "placeholder") return publishPlaceholder(ctx, target, account, row.account, oneTime);
    return npm(Effect.gen(function* () {
      const service = yield* NpmRegistry;
      const input = { packageName: target.packageName, claims: publisher(target), account, ...(oneTime === undefined ? {} : { otp: oneTime }) };
      if (state.phase === "add") return yield* service.addTrustedPublisher(input);
      return yield* service.hasTrustedPublisher(input);
    }));
  };
  // An add is always followed by a fresh read of the exact tuple and direct-publish permission.
  let result = await ask(otp);
  const again = (phase: Phase, index = state.index) =>
    saveState(ctx, row, leaseId, { ...state, phase, index, approval: undefined, notBefore: Date.now() + POLL_MS });
  if (result.status === "secondFactorRequired") {
    const page = result as SecondFactorRequired;
    const approval = webApproval(page.pageUrl, page.resultUrl, registry());
    if (approval === null) return stop("npm returned an unsupported approval step.");
    const signed = await answerPage(ctx, row, approval.page);
    if (signed.submitted) {
      const polled = await pollWebApproval(approval.poll, registry());
      if (polled.status === "approved") {
        await passkeyAccepted(ctx, { organization: row.organization, connection: row.connection, credentialId: signed.credentialId });
        result = await ask(polled.otp);
      }
    }
    if (result.status === "secondFactorRequired") {
      const passkeyId = await ctx.runQuery(internal.passkeyReference.forOrganization, { organization: row.organization });
      return saveState(ctx, row, leaseId, { ...state, approval, notBefore: Date.now() + LOGIN_POLL_MS })
        .then((reply) => reply.status === "waiting" ? { ...reply, rpId: NPM_RP_ID, ...(passkeyId === null ? {} : { passkeyId }) } : reply);
    }
  }
  if (result.status === "refused") return stop("That npm package already exists outside this repository's reservation.");
  if (result.status === "retry") return again(state.phase);
  if (state.phase === "placeholder") return again("inspect");
  if (state.phase === "add") return again("verify");
  if ("value" in result && result.value === false) return state.phase === "verify" ? stop("npm did not confirm the trusted publisher.") : again("add");
  if (!await ctx.runMutation(internal.trustData.record, { requestId: row._id, leaseId, target })) return stop("The npm publish grant changed. Try again.");
  return again("inspect", state.index + 1);
}

export const poll = action({
  args: { ...requestArgs, permitted: v.array(trustTarget) },
  returns: trustSetupReply,
  handler: async (ctx, { permitted, ...args }): Promise<TrustSetupReply> => {
    const leaseId = crypto.randomUUID();
    const claimed = await ctx.runMutation(internal.trustData.lock, { ...args, leaseId });
    if (claimed === null) return refused("This npm approval already ended. Start again to get a new link.");
    if (!claimed.locked) return { status: "working", requestId: args.requestId, account: claimed.account, count: claimed.count, pollAfterMs: POLL_MS };
    const { row } = claimed;
    const state = await readState(row);
    if (state === null) {
      await end(ctx, row, leaseId, state);
      return refused("The npm approval session could not be read.");
    }
    try {
      return await resume(ctx, row, leaseId, state, permitted);
    } catch {
      await end(ctx, row, leaseId, state);
      return refused("npm could not verify trusted publishing. Try again.");
    }
  },
});

export const cancel = action({
  args: requestArgs,
  returns: v.boolean(),
  handler: async (ctx, args): Promise<boolean> => {
    const leaseId = crypto.randomUUID();
    const claimed = await ctx.runMutation(internal.trustData.lock, { ...args, leaseId });
    if (claimed === null) return true;
    if (!claimed.locked) return false;
    await end(ctx, claimed.row, leaseId, await readState(claimed.row));
    return true;
  },
});
