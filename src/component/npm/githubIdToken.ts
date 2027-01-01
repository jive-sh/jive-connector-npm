import { Data, Effect, Option, Schema, pipe } from "effect";
import { createRemoteJWKSet, jwtVerify, type JWTVerifyGetKey } from "jose";
import { NPM_AUDIENCE, PIPELINE_WORKFLOW_FILE } from "../../oidc";
import { repositoryNameOf } from "./names";

export const GITHUB_ACTIONS_JWKS_URL = "https://token.actions.githubusercontent.com/.well-known/jwks";
export const GITHUB_ACTIONS_ISSUER = "https://token.actions.githubusercontent.com";

const DEFAULT_BRANCH_REF = "refs/heads/main";
const SHARED_WORKFLOW_REF = "jive-sh/jive/.github/workflows/reusable-pipeline.yml@refs/heads/main";

const DeployClaims = Schema.Struct({
  repository: Schema.NonEmptyString,
  repository_id: Schema.NonEmptyString,
  repository_owner_id: Schema.NonEmptyString,
  workflow_ref: Schema.NonEmptyString,
  job_workflow_ref: Schema.Literal(SHARED_WORKFLOW_REF),
  ref: Schema.Literal(DEFAULT_BRANCH_REF),
  environment: Schema.NonEmptyString,
  event_name: Schema.Literals(["push", "workflow_dispatch"]),
  ref_protected: Schema.Literals(["true", true]),
  runner_environment: Schema.Literal("github-hosted"),
  check_run_id: Schema.NonEmptyString,
  run_id: Schema.NonEmptyString,
  run_attempt: Schema.NonEmptyString,
});
const JiveIssuer = Schema.Struct({ issuer: Schema.Literal(GITHUB_ACTIONS_ISSUER) });

export interface ExpectedJob {
  readonly repository: { readonly owner: string; readonly name: string };
  readonly environment: string;
}

export class IdTokenRefused extends Data.TaggedError("IdTokenRefused")<{ readonly reason: string }> {
  override get message(): string {
    return "the job's GitHub ID token for npm is refused: " + this.reason;
  }
}

const error = (reason: string) => new IdTokenRefused({ reason });

const deployClaims = (claims: unknown) =>
  Effect.gen(function* () {
    const job = yield* pipe(
      Schema.decodeUnknownEffect(DeployClaims)(claims),
      Effect.mapError(() => error("it lacks the required claims for a protected deploy job of the shared pipeline")),
    );
    const maybeName = Option.filter(
      repositoryNameOf(job.repository),
      ({ owner, name }) =>
        job.workflow_ref.toLowerCase().startsWith(`${owner}/${name}/`.toLowerCase()) &&
        job.workflow_ref.slice(`${owner}/${name}/`.length) === `.github/workflows/${PIPELINE_WORKFLOW_FILE}@${job.ref}`,
    );
    if (Option.isNone(maybeName)) return yield* error("it isn't from this repository's " + PIPELINE_WORKFLOW_FILE + " on the allowed ref");
    return { ...job, repositoryName: maybeName.value };
  });

/** Resolves an explicitly configured GitHub Actions JWKS URL, defaulting to `GITHUB_ACTIONS_JWKS_URL`. */
export function githubActionsJwksUrlOf(maybeConfiguredUrl: Option.Option<string>): string {
  return Option.getOrElse(maybeConfiguredUrl, () => GITHUB_ACTIONS_JWKS_URL);
}

/** GitHub's key set, with jose's caching and cooldown. A key set injected by tests replaces it. */
export function githubKeySet(url: string): JWTVerifyGetKey {
  return createRemoteJWKSet(new URL(url));
}

/** GitHub's key set for `maybeJwksUrl` (or `GITHUB_ACTIONS_JWKS_URL`), with jose's caching and cooldown. */
export function githubKeySetFor(maybeJwksUrl: Option.Option<string> = Option.none()): JWTVerifyGetKey {
  return githubKeySet(githubActionsJwksUrlOf(maybeJwksUrl));
}

const signedNpmDeploy = ({ idToken, keys }: { readonly idToken: string; readonly keys: JWTVerifyGetKey }) =>
  Effect.gen(function* () {
    const verified = yield* Effect.tryPromise({
      try: () =>
        jwtVerify(idToken, keys, {
          issuer: GITHUB_ACTIONS_ISSUER,
          audience: NPM_AUDIENCE,
          algorithms: ["RS256"],
          requiredClaims: ["exp"],
        }),
      catch: () => error("signature, issuer, audience or expiration could not be verified"),
    });
    return yield* deployClaims(verified.payload);
  });

/** The installing server also binds the audience tokens with verifyNpmPublishJob before calling the connector. */
export function verifyIdToken(input: {
  readonly idToken: string;
  readonly expected: ExpectedJob;
  readonly keys: JWTVerifyGetKey;
}): Effect.Effect<void, IdTokenRefused> {
  return Effect.gen(function* () {
    const { owner, name } = input.expected.repository;
    const claims = yield* signedNpmDeploy(input);
    if (claims.repository.toLowerCase() !== (owner + "/" + name).toLowerCase()) return yield* error("it is for another repository");
    if (claims.environment !== input.expected.environment) return yield* error("it is for another environment");
  });
}

/**
 * Called by the server with the identity Convex authenticated for Jive's audience.
 * The npm-audience token must identify the same GitHub job and the same immutable owner and repository IDs.
 * The server uses these verified IDs to resolve the repository and this publisher context to provision it.
 */
export function verifyNpmPublishJob(
  input: {
    readonly verifiedJiveIdentity: unknown;
    readonly idToken: string;
    /** Keys to check the token with; none to fetch from `maybeJwksUrl` (or `GITHUB_ACTIONS_JWKS_URL`). */
    readonly maybeKeys: Option.Option<JWTVerifyGetKey>;
  },
  maybeJwksUrl: Option.Option<string> = Option.none(),
) {
  return Effect.gen(function* () {
    yield* pipe(
      Schema.decodeUnknownEffect(JiveIssuer)(input.verifiedJiveIdentity),
      Effect.mapError(() => error("the server has no authenticated GitHub Actions identity")),
    );
    const jive = yield* deployClaims(input.verifiedJiveIdentity);
    const keys = yield* Option.match(input.maybeKeys, {
      onSome: (provided) => Effect.succeed(provided),
      onNone: () =>
        Effect.try({
          try: () => githubKeySetFor(maybeJwksUrl),
          catch: () => error("the configured GitHub Actions JWKS URL is invalid"),
        }),
    });
    const npm = yield* signedNpmDeploy({ idToken: input.idToken, keys });
    if (
      npm.repository_id !== jive.repository_id ||
      npm.repository_owner_id !== jive.repository_owner_id ||
      npm.repository.toLowerCase() !== jive.repository.toLowerCase()
    ) {
      return yield* error("the two audiences identify different GitHub repositories or owners");
    }
    if (
      npm.check_run_id !== jive.check_run_id ||
      npm.run_id !== jive.run_id ||
      npm.run_attempt !== jive.run_attempt ||
      npm.environment !== jive.environment ||
      npm.event_name !== jive.event_name
    ) {
      return yield* error("the two audiences identify different GitHub deploy jobs");
    }
    return {
      repositoryId: jive.repository_id,
      repositoryOwnerId: jive.repository_owner_id,
      repository: jive.repositoryName,
      workflowFile: PIPELINE_WORKFLOW_FILE,
      environment: jive.environment,
    };
  });
}
