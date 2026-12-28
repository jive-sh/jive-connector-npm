# jive-connector-npm

A Jive connector to npm. An organization connects its npm account once, and Jive then creates its packages, decides which GitHub workflows may publish each one, and hands a deploy job an npm token that can publish only that job's package, for about an hour. Nobody copies an npm token into a CI secret, and the account's own credential never leaves the connector.

It is a Convex component. It implements one provider kind, `package-registry` from `jive-resource-provider-package-registry`, with two resource types:

| Resource type | Permissions | What it is |
| --- | --- | --- |
| `organization` | `read` | An npm organization, the owner of a scope such as `@acme` |
| `package` | `publish`, `administer` | One npm package and the trusted publishers allowed to publish it |

## Install

Import `npmIdentity` from the package root for the system, display name, connect hosts and sign-in. A person signs in with npm's browser login, which the app shows as a device sign-in (`connectHosts: ["app"]`). No browser extension takes part.

```ts
import { defineApp } from "convex/server";
import { v } from "convex/values";
import npm from "jive-connector-npm/convex.config.js";

const app = defineApp({ env: { CONNECTION_KEY: v.optional(v.string()) } });
app.use(npm, { env: { CONNECTION_KEY: app.env.CONNECTION_KEY } });
export default app;
```

The component mounts as `packageRegistryNpm`, a name kept from the package's earlier name so that existing installs keep their `packages` and `provisioningClaims` tables. Its functions are at `components.packageRegistryNpm`. Set `CONNECTION_KEY` on the installing deployment before connecting an account. The connector expects a key version followed by a colon and the base64 encoding of 32 random bytes.

## What a connection can do

A person selects the resource types to enable before signing in. npm's [browser login](https://docs.npmjs.com/cli/v12/commands/npm-login) signs in the whole account and takes no scope or permission. So every selection asks npm for the same thing: a session that npm ends after [two hours](https://github.blog/changelog/2025-12-09-npm-classic-tokens-revoked-session-based-auth-and-cli-token-management-now-available/). That session covers both types. The connection then serves only the selected types: the component refuses calls on the others, and trust setup refuses a connection that didn't enable packages.

| Provider | Resource type | What the session does at npm |
| --- | --- | --- |
| `package-registry` | `organization` | Checks that the account can read an organization's members. npm creates and deletes organizations only on its own pages. |
| `package-registry` | `package` | Publishes a new package's `0.0.0` placeholder, registers and removes trusted publishers, changes access, reads packages, and unpublishes packages. |

Use `connection.request({ requested })` to see what a sign-in asks npm for and the warning to show. Each entry in `requested` names a `provider` and `resourceType`. The request is the same for every selection, `{ scopes: [], parameters: {} }`. The warning reads: "This two-hour session acts as your npm account, with its permissions on packages and organizations, including any rights to publish packages, change who can publish them or unpublish them. npm may ask for your security key before a change." Depending on the account's two-factor setting, npm may ask for its [security key](https://docs.npmjs.com/about-two-factor-authentication/) before writes such as publishing or changing access.

**A token from anywhere else covers no type.** npm says nothing about what such a token may do. A [granular access token](https://docs.npmjs.com/about-access-tokens) can be limited to some packages, scopes or organizations, or to reading. So `connection.connect` refuses one whatever it requests, and leaves it at npm unless its blob says Jive may end it. The device sign-in marks npm's session by setting `sessionExpiresAt` in the blob, and that field is what makes a token a session here.

A connection stored by `jive-connector-package-registry-npm` 0.8.1 or earlier has no recorded types. It keeps serving both, as it did before.

## Connect and grant access

The installing app verifies the caller’s organization and role. An owner connects the organization's npm account with `deviceSignIn.start`, giving the checked resource types, then calls `deviceSignIn.poll` until the person approves npm's browser login. The component checks the session with npm, seals it, and answers the connection ID that identifies the connection in every later call.

### Account status

`connection.forOrganization({ organization })` lists the organization's npm accounts, each with a `status`:

| Status | When |
| --- | --- |
| `Connected` | npm accepts the sign-in, and the organization's passkey is one of the account's security keys. |
| `SetupIncomplete` | The passkey step isn't proven yet. `missing` names the step, `passkey`. |
| `SignInExpired` | npm refused the account's token on some call. A new sign-in clears it. |

A sign-in expires only on npm's 401 "the token is invalid" ([npm's API](https://api-docs.npmjs.com/)). A 401 that asks for a one-time password, the security-key page or another address doesn't count ([how npm's client tells them apart](https://github.com/npm/npm-registry-fetch/blob/main/lib/check-response.js)), and neither does a 403, a 429, a 5xx answer or a timeout. The connector learns this from the calls it makes anyway. npm ends a session after two hours without telling anyone, so an account nobody uses keeps its last status until the next call.

### Add the organization's passkey to the npm account

npm asks for a security key before a guarded write. The organization's passkey can be that key, so no person has to approve each write. The organization's server holds the key; the connector never does.

1. A person opens the step's `url`, `https://www.npmjs.com/settings/<account>/tfa`, and follows its instructions: "Click Add Security Key and choose Jive (<org>)". `connection.forOrganization` gives both in the account's `setup`.
2. An owner completes the step. The organization's server calls `connection.completeSetupStep({ connection, organization, step: "passkey" })`.
3. The connector asks npm to list the trusted publishers of a package the account may write to. npm puts its security-key page in front of that list, as [`npm trust list`](https://github.com/npm/cli/blob/latest/lib/commands/trust/list.js) shows. The organization's passkey answers the page.
4. The step is done once npm approves. Nothing changes at npm, and the one-time result npm gives is not used.

The step stays incomplete, with a reason, when npm lists other keys for the account, doesn't confirm the key, doesn't ask for one, or shows a bot check, and when the account may write to no package yet. A real guarded write that npm approves with the passkey completes the step too.

The connector's identity declares `passkeySites: ["www.npmjs.com"]`. The organization's server signs for that site and no other when this connector asks. The setup step, same-origin settings URL, and WebAuthn assertion construction come from `jive-abstract-connector`'s `organizationPasskeyStep`, `passkeySiteUrl`, and `buildOrganizationPasskeyAssertion`.

`passkeyReference.note({ organization, passkeyId })` stores which credential the passkey is, for an approval a person has to give.

Use `connection.allow` to assign grants to a verified holder such as `repository:<id>` or `organization:deploy-setup:<uuid>`. A grant names a resource type, resource instance, and permission. Reads and publishing use the `package` grant with `publish` permission. Deploy-time setup (`packages.setup`), updates, and removal use `administer`. npm exposes no immutable resource ID, so a grant requiring one fails closed.

A Jive workflow declares a named `package` and the permissions it needs. Its organization binds the name to a package on its own npm connector. Publishing from CI separately requires a verified repository job and a trusted publisher for that package.

## Provision a package

Packages and trusted publishers are provisioned only through organization deploy-time setup (`packages.setup`) or the owner-approved `trustSetup` flow. Caller-supplied trusted publishers are never accepted:

- `packages.create` is always refused. No caller holding a `publish` or `administer` grant can create a package or register caller-supplied trusted publishers through `packages.create`.
- `packages.update` refuses any call that supplies `changes.publishers`. Non-publisher updates (such as changing `changes.access`) remain available to the bound `repository:<immutableId>` caller holding an `administer` grant.

### Deploy-time `packages.setup`

When an organization wires a `package-registry.package` resource to a `git-host.repository` resource during organization deploy, it calls `packages.setup`:

```ts
const answer = await ctx.runAction(components.packageRegistryNpm.packages.setup, {
  connection,
  caller: { organization, holder: `organization:deploy-setup:${runId}` },
  id: "@example/site",
  repository: {
    provider: "git-host",
    resourceType: "repository",
    id: "example/site",
    system: "github",
    parts: { organization: "example", name: "site" },
    immutableId: "101",
  },
});
```

`packages.setup` requires the `administer` grant on the package and fails closed on pinned (`immutableId`) grants just like every other package call. It accepts **only** `organization:deploy-setup:<uuid>` and refuses `repository:<id>`, `person:*`, `workflow:*`, and every other holder.

`repository` must identify a GitHub `git-host` `repository` (`system`, when provided, must be `"github"`; `id` must be `<owner>/<name>`; `parts`, when provided, must carry matching `organization` and `name`; and `immutableId` must be a 1–20 digit numeric ID). Optional `access`, `workflowFile`, and `environment` default to `"public"`, `"pipeline.yml"`, and `"latest"`.

The component checks that the connected account maintains an existing package, then reserves the package for the repository before any registry write. It publishes a `0.0.0` placeholder when the package is missing. If npm accepts a publisher but the worker loses its claim, the reservation stays with the repository and a retry reconciles the publisher from npm. Only a completed provisioning is listed as ready for publishing. A concurrent call returns `inProgress` while another worker holds the claim:
- a package already bound to or reserved for a different `codeRepositoryId` is refused without contacting npm;
- a package already bound to the same `codeRepositoryId` succeeds idempotently on repeat deploys and registers trusted publishing for a renamed `<owner>/<name>` while preserving the lasting `codeRepositoryId`;
- a new package is bound to `codeRepositoryId = repository.immutableId` so subsequent `connection.issue`, `packages.get`, `packages.update` (for non-publisher changes), and `packages.remove` calls from `repository:<immutableId>` work seamlessly while other repositories remain refused.

A package whose publisher `trustSetup` already verified is ready without any call to npm. Any other package needs npm's trusted-publisher calls, and npm refuses those for a [granular access token that bypasses two-factor authentication](https://docs.npmjs.com/cli/v11/commands/npm-trust/#prerequisites), the kind of long-lived token a CI publishes with. A connection holding such a token therefore can't provision that package: npm answers 403, and `packages.setup` answers `refused`, naming that token and the owner's trusted publishing setup as the way through.

The component keeps a publisher that has published or one it registered within the past 47 hours. It replaces an older unvalidated publisher because npm expires configurations after two days without a first publish. The app derives the publisher repository, workflow, and environment from verified context. Scope listings require an account holder with a grant. The app must restrict that call to organization administrators.

A guarded write asks the organization's server to sign with the organization's passkey. The connector fetches npm's security-key page, has the server sign it for `www.npmjs.com`, posts what npm's own page posts, and sends the write again with npm's one-time result. It never holds the private key. The server gives the connector its signer once, through `connection.configurePasskeySigner`. When the page is a bot check, no signer is configured, or the organization has no passkey for `www.npmjs.com`, the write returns `passkeyApproval` with the page and the passkey reference, when the connection has one. `trustSetup` does the same for a batch of trusted publishers and, while it is still waiting on that page, includes `rpId`. A removal returns `personNeeded` with the page instead, as [Remove a package](#remove-a-package) describes. The token for the connected account stays sealed in the component between calls. `packages.get`, `list`, `update`, and `remove` use the same grant gate. npm requires a person to create or remove an organization.

## Publish from a job

The installing server calls `verifyNpmPublishJob` with the authenticated Jive-audience identity and the GitHub Actions ID token for audience `npm:registry.npmjs.org`. This verifies that the immutable owner and repository IDs and the job match. Both identities must name the shared deploy workflow on a protected main branch, a GitHub-hosted runner, and a push or manual run. The npm token must also carry a valid expiration.

For each publish invocation, the server calls `connection.issue` with the verified repository and a `package:publish` grant for the exact package. The connector requires a ready repository binding and checks the signed npm identity before the exchange. npm decides whether the package’s trusted publisher accepts that job. A successful exchange returns `NPM_TOKEN` and its expiry for use by that publish invocation.

A missing or invalid identity returns `refused`. A verified job whose package has no accepting publisher returns `unavailable`. Either result stops that publish. The component uses the connected account to provision a new package and to register or renew publishers. [npm trusted publishing documentation](https://docs.npmjs.com/trusted-publishers/)

An installing organization can use `trustSetup` with `firstRelease: true` for one package with an exact repository publish grant. This starts a separate owner approval session. After npm signs in the owner, the component checks that the package is missing, reserves its name for that repository, and uses the sealed web session to publish `0.0.0`. On a retry it resumes a package already published under that reservation. The usual publisher registration and readback follow. The owner-facing wrapper must pin the target and pass the same `firstRelease` flag to start, poll, and cancel.

npm forgets a browser login nobody signed in to after 5 minutes: its done URL answers 202 until then and 404 after. So `trustSetup.start` never hands back an earlier request that is still waiting for its npm sign-in. It ends that request and opens a new npm login, so every tap gets a live link. An earlier request that already has its npm session resumes. A registry outage, rate limit or network error while the login waits keeps it waiting; a 404 ends it and answers `refused` with a reason that says to start again.

## Remove a package

`packages.remove` unpublishes every version of a package from npm. The caller needs the `package` grant with `administer` permission. A repository may remove only a package that is bound to it or to no repository.

```ts
const answer = await ctx.runAction(components.packageRegistryNpm.packages.remove, {
  connection,
  caller: { organization, holder: `repository:${repositoryId}` },
  id: "@example/site",
});
```

The connector makes the two requests that `npm unpublish <name> --force` makes. It reads the package's document from npm's primary copy with `GET /<name>?write=true`, to learn its current revision. Then it deletes that revision with `DELETE /<name>/-rev/<revision>`, which removes every version at once. A removal holds the package's provisioning claim while it runs, so it never runs beside a provisioning or another removal of the same package.

| Answer | What it means |
| --- | --- |
| `removed` | npm unpublished the package. The component forgets the package's repository binding, so `resource.packagesOfCodeRepositories` no longer lists it. |
| `missing` | npm has no such package, or it was unpublished before. The connector deletes nothing and forgets any binding the component still holds. |
| `personNeeded` | npm asks for its security key. A person approves npm's page at `url`, and then the caller calls `remove` again. |
| `refused` | The caller has no grant, the package is bound to another repository, another call is changing the package, npm's unpublish policy keeps the package, or npm answered either request with another status. The reason says which. For another status it names the request (`GET ?write=true` or the `DELETE`), the status, and npm's own words from the answer's body (its JSON `error`, else its `message`, else the text), cut at 300 characters. |

**npm's second factor.** npm may answer the delete with its security-key page. The connector then asks the organization's server to sign that page with the organization's passkey, as it does for other guarded writes. If npm accepts the passkey, the connector deletes again with npm's one-time result in the `npm-otp` header. If no signer is configured or the organization has no npm passkey, the removal answers `personNeeded` with npm's page. In `jive-abstract-connector` 0.10.0 a removal has no `passkeyApproval` answer, so a person approves the page instead. The connector remembers the page. While npm's page still waits, the next `remove` answers `personNeeded` again and deletes nothing. Once the page is approved, the next `remove` reads the revision again and deletes it with the one-time result.

**npm's unpublish policy.** npm removes a package published more than 72 hours ago only when all of these hold: no other package in the public registry depends on it, it had fewer than 300 downloads over the last week, and it has a single owner ([npm Unpublish Policy](https://docs.npmjs.com/policies/unpublish#packages-published-more-than-72-hours-ago)). A package published in the last 72 hours needs only the first. When npm refuses, `remove` answers `refused` and names each condition npm says failed, in npm's own words, such as "it has dependent packages in the registry". Nothing changes at npm or in the component. The connector never asks npm again on its own. Call `remove` again once the condition no longer holds, for example after the dependent package is removed.

**It can't be undone.** After npm unpublishes a package, no version of it can be published again under the same `name@version`. npm also accepts no new version of the package for 24 hours ([npm Unpublish Policy](https://docs.npmjs.com/policies/unpublish#considerations)).

Before 0.2.0, `remove` deleted nothing. It answered `personNeeded` with the package's page on npm.

## Moving from jive-connector-package-registry-npm

This package was published as `jive-connector-package-registry-npm` up to 0.8.1. `jive-connector-npm` 0.1.0 is that component on `jive-abstract-connector` 0.10.0. A sign-in now names the resource types it enables, as described above. The connection functions `offers`, `request`, `exportSealed` and `importSealed` are new. The component is still named `packageRegistryNpm`. So a consumer that swaps the package keeps its `packages` and `provisioningClaims` tables, its sealed connections and grants, and every connection address of the form `packageRegistryNpm:<id>`. No data moves.

An organization server built on `jive-abstract-organization`'s `installConnectors` changes four lines. Its sign-in sends the selected resource types only for a connector marked `requestedResources: true`:

```diff
 // package.json
-"jive-connector-package-registry-npm": "0.8.1",
+"jive-connector-npm": "0.3.0",

 // convex.config.ts: the components key, the mount name, stays packageRegistryNpm
-import npm from "jive-connector-package-registry-npm/convex.config.js"
+import npm from "jive-connector-npm/convex.config.js"

 // installed.ts
-import { npmIdentity } from "jive-connector-package-registry-npm"
+import { npmIdentity } from "jive-connector-npm"
-  { mount: "packageRegistryNpm", identity: npmIdentity },
+  { mount: "packageRegistryNpm", identity: npmIdentity, requestedResources: true },
```

All 14 legacy pre-rename `jive-connector-<kind>-<vendor>` and `jive-abstract-connector-<kind>` packages (including
`jive-connector-package-registry-npm`) have zero active code dependents across Jive repositories, including
`@jive-sh/server`, and 3 legacy GitHub repositories have been deleted; npm unpublish is tracked in
[jive-sh/jive-abstract-connector#1](https://github.com/jive-sh/jive-abstract-connector/issues/1). `jive-connector-npm`
refuses pasted granular tokens and requires npm browser device sign-in (`deviceSignIn.start` / `deviceSignIn.poll`).

## Verify locally

The component tests use in-memory Convex and a loopback registry and signing key set. They cover the device sign-in, which resource types a token covers, permission checks, repository binding, retained rows, provisioning claims, exchange results, and package removal. The removal tests answer with npm's recorded refusals of an unpublish, and with documents shaped like npm's recorded answers for a live package and an unpublished one. `test/registry.test.ts` pushes the example app with this source to a local Convex backend of its own, in `dist/registry-app`, and calls the component there, inside Convex's runtime. So `bun test` passes on a fresh clone, before any build. It downloads Convex's backend the first time.

`bun run jive:cicd:audit` type-checks, tests, lints and format-checks the package, checks the generated code, and pushes the example app with the packed component. `test/this-machine-only.ts` refuses any `fetch` of a test that would leave the machine. [What may be absent is an `Option`](https://github.com/jive-sh/jive-abstract-connector#what-may-be-absent), and `test/absence.test.ts` pins the exact text of each null and each missing key.

0.5.0 needs `jive-abstract-connector` 0.14.0 and `jive-abstract-organization` 0.36.0. It replaces `passkeyReference.setupStatus`, `setupStatuses`, `markVerified` and `configureSigner` with `connection.forOrganization`, `completeSetupStep` and `configurePasskeySigner`, and `trustSetup.poll` no longer takes `passkeySignerHandle`. 0.4.0 took a person's word that the passkey was added. That isn't carried over, so an account reads `SetupIncomplete` until npm proves the key.
