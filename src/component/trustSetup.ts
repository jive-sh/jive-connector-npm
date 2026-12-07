import { v } from "convex/values";
import { Effect } from "effect";
import { open, seal } from "jive-abstract-connector";
import { PIPELINE_WORKFLOW_FILE } from "../oidc";
import { api, internal } from "./_generated/api";
import type { Doc, Id } from "./_generated/dataModel";
import { action, env, internalAction, type ActionCtx } from "./_generated/server";
import { npmRegistryLayer } from "./npm/impl";
import { NpmRegistry, type SecondFactorRequired } from "./npm/interface";
import { submitOrgPasskey } from "./npm/orgPasskey";
import { beginWebLogin, endWebSession, pollWebApproval, pollWebLogin, webApproval } from "./npm/webLogin";
import { trustSetupArgs, trustSetupReply, trustTarget, type TrustSetupReply, type TrustTarget } from "./trustState";

const TTL = 15 * 60_000;
const POLL_MS = 2000;
const LOGIN_POLL_MS = 5000;
const registry = () => env.NPM_REGISTRY_URL ?? "https://registry.npmjs.org";
const npm = <A, E>(effect: Effect.Effect<A, E, NpmRegistry>) =>
  Effect.runPromise(effect.pipe(Effect.provide(npmRegistryLayer(registry()))));

type Phase = "inspect" | "add" | "verify";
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

const binding = (input: Pick<RequestRow, "organization" | "owner" | "connection" | "expiresAt">) =>
  JSON.stringify(["npm-trust", input.organization, input.owner, input.connection, input.expiresAt]);

async function saveState(ctx: ActionCtx, row: RequestRow, leaseId: string, state: State): Promise<TrustSetupReply> {
  const secret = await seal(env.CONNECTION_KEY, JSON.stringify(state), binding(row));
  if (typeof secret === "string") return refused("The npm approval session could not be saved.");
  if (!await ctx.runMutation(internal.trustData.save, { requestId: row._id, leaseId, secret })) return refused("The npm approval session ended.");
  const page = state.kind === "login" ? state.page : state.approval?.page;
  return page === undefined ? working(row) : waiting(row, state, page);
}

async function readState(row: RequestRow): Promise<State | null> {
  const opened = await open(env.CONNECTION_KEY, row.secret, binding(row));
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
    if (args.targets.length === 0 || args.targets.length > 80 ||
      new Set(args.targets.map(({ packageName }) => packageName)).size !== args.targets.length) return refused("The npm package list changed. Try again.");
    const { targets, ...identity } = args;
    const prior = await ctx.runQuery(api.trustData.active, identity);
    const account = await ctx.runQuery(internal.trustData.connectedAccount, { organization: args.organization, connection: args.connection });
    if (account === null) return refused("The npm account is no longer connected.");
    if (prior !== null) return { status: "working", requestId: prior, account: account.name, count: targets.length, pollAfterMs: POLL_MS };
    const login = await beginWebLogin(registry()).catch(() => null);
    if (!login?.verificationUrlComplete) return refused("npm could not start the approval session.");
    const pending = { ...args, account: account.name, expiresAt: Date.now() + TTL };
    const state: State = { kind: "login", page: login.verificationUrlComplete, login: login.deviceCode, notBefore: Date.now() + LOGIN_POLL_MS };
    const secret = await seal(env.CONNECTION_KEY, JSON.stringify(state), binding(pending));
    if (typeof secret === "string") return refused("The npm approval session could not be saved.");
    const requestId = await ctx.runMutation(internal.trustData.install, { ...pending, secret });
    if (requestId === null) return refused("An npm approval is already in progress or its grants changed.");
    await ctx.scheduler.runAfter(TTL + 75_000, internal.trustSetup.expire, { requestId });
    return { status: "waiting", requestId, account: account.name, count: targets.length, url: state.page, pollAfterMs: LOGIN_POLL_MS };
  },
});

const publisher = (target: TrustTarget) =>
  ({ provider: "github" as const, repository: target.repository, workflowFile: PIPELINE_WORKFLOW_FILE, environment: target.environment });

async function resume(ctx: ActionCtx, row: RequestRow, leaseId: string, state: State, permitted: TrustTarget[]): Promise<TrustSetupReply> {
  const stop = async (reason: string) => {
    await end(ctx, row, leaseId, state);
    return refused(reason);
  };
  if (Date.now() < state.notBefore) return saveState(ctx, row, leaseId, state);
  if (state.kind === "login") {
    let current = state;
    if (current.securityKeyAttempted !== true) {
      await submitOrgPasskey(row.organization, current.page).catch(() => false);
      current = { ...current, securityKeyAttempted: true };
    }
    const login = await pollWebLogin(current.login, registry());
    if (login.status === "expired") return stop("The npm approval session expired.");
    if (login.status === "pending") return saveState(ctx, row, leaseId, { ...current, notBefore: Date.now() + LOGIN_POLL_MS + login.extraMs });
    const name = await npm(Effect.gen(function* () { return yield* (yield* NpmRegistry).username({ token: login.token }); })).catch(() => null);
    if (name?.toLowerCase() !== row.account.toLowerCase()) {
      await revoke(login.token);
      return stop("Sign in to the npm account shown in Connectors.");
    }
    return saveState(ctx, row, leaseId, { kind: "trust", token: login.token, index: 0, phase: "inspect", notBefore: Date.now() });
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
    if (result.status === "expired") return stop("The npm approval expired.");
    otp = result.otp;
  }
  const ask = (oneTime?: string) => npm(Effect.gen(function* () {
    const service = yield* NpmRegistry;
    const input = { packageName: target.packageName, claims: publisher(target), account, ...(oneTime === undefined ? {} : { otp: oneTime }) };
    if (state.phase === "add") return yield* service.addTrustedPublisher(input);
    return yield* service.hasTrustedPublisher(input);
  }));
  // An add is always followed by a fresh read of the exact tuple and direct-publish permission.
  let result = await ask(otp);
  const again = (phase: Phase, index = state.index) =>
    saveState(ctx, row, leaseId, { ...state, phase, index, approval: undefined, notBefore: Date.now() + POLL_MS });
  if (result.status === "secondFactorRequired") {
    const page = result as SecondFactorRequired;
    const approval = webApproval(page.pageUrl, page.resultUrl, registry());
    if (approval === null) return stop("npm returned an unsupported approval step.");
    const submitted = await submitOrgPasskey(row.organization, approval.page).catch(() => false);
    if (submitted) {
      const polled = await pollWebApproval(approval.poll, registry());
      if (polled.status === "approved") result = await ask(polled.otp);
    }
    if (result.status === "secondFactorRequired") {
      const passkeyId = await ctx.runQuery(internal.passkeyReference.forOrganization, { organization: row.organization });
      return saveState(ctx, row, leaseId, { ...state, approval, notBefore: Date.now() + LOGIN_POLL_MS })
        .then((reply) => reply.status === "waiting" ? { ...reply, rpId: "www.npmjs.com", ...(passkeyId === null ? {} : { passkeyId }) } : reply);
    }
  }
  if (state.phase === "add") return again("verify");
  if (result.value === false) return state.phase === "verify" ? stop("npm did not confirm the trusted publisher.") : again("add");
  if (!await ctx.runMutation(internal.trustData.record, { requestId: row._id, leaseId, target })) return stop("The npm publish grant changed. Try again.");
  return again("inspect", state.index + 1);
}

export const poll = action({
  args: { ...requestArgs, permitted: v.array(trustTarget) },
  returns: trustSetupReply,
  handler: async (ctx, { permitted, ...args }): Promise<TrustSetupReply> => {
    const leaseId = crypto.randomUUID();
    const claimed = await ctx.runMutation(internal.trustData.lock, { ...args, leaseId });
    if (claimed === null) return refused("The npm approval session expired.");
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
