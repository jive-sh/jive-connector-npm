# jive-connector-npm

A Jive connector to npm. An organization connects its npm account once, and Jive then creates its packages, decides which GitHub workflows may publish each one, and hands a deploy job an npm token that can publish only that job's package, for about an hour. Nobody copies an npm token into a CI secret, and the account's own credential never leaves the connector.

It is a Convex component. It implements one provider kind, `package-registry` from `jive-abstract-resource-provider-package-registry`, with two resource types:

| Resource type | Permissions | What it is |
| --- | --- | --- |
| `organization` | `read` | An npm organization, the owner of a scope such as `@acme` |
| `package` | `publish`, `administer` | One npm package and the trusted publishers allowed to publish it |

## Install

Import `npmIdentity` from the package root for the system, display name and sign-in. A person signs in with npm's browser login, which the app shows as a device sign-in. No browser extension takes part, so its connect host list is empty.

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
| `package-registry` | `package` | Publishes a new package's `0.0.0` placeholder, registers and removes trusted publishers, changes access, and reads packages. |

Use `connection.request({ requested })` to see what a sign-in asks npm for and the warning to show. Each entry in `requested` names a `provider` and `resourceType`. The request is the same for every selection, `{ scopes: [], parameters: {} }`. The warning reads: "This two-hour session acts as your npm account, with its permissions on packages and organizations, including any rights to publish packages or change who can publish them. npm may ask for your security key before a change." Depending on the account's two-factor setting, npm may ask for its [security key](https://docs.npmjs.com/about-two-factor-authentication/) before writes such as publishing or changing access.

**A token from anywhere else covers no type.** npm says nothing about what such a token may do. A [granular access token](https://docs.npmjs.com/about-access-tokens) can be limited to some packages, scopes or organizations, or to reading. So `connection.connect` refuses one whatever it requests, and leaves it at npm unless its blob says Jive may end it. The device sign-in marks npm's session by setting `sessionExpiresAt` in the blob, and that field is what makes a token a session here.

A connection stored by `jive-connector-package-registry-npm` 0.8.1 or earlier has no recorded types. It keeps serving both, as it did before.

## Connect and grant access

The installing app verifies the caller’s organization and role. An owner connects the organization's npm account with `deviceSignIn.start`, giving the checked resource types, then calls `deviceSignIn.poll` until the person approves npm's browser login. The component checks the session with npm, seals it, and answers the connection ID that identifies the connection in every later call.

Use `connection.allow` to assign grants to a verified holder such as `repository:<id>`. A grant names a resource type, resource instance, and permission. Creation and reads use the `package` grant with `publish` permission. Updates and removal use `administer`. npm exposes no immutable resource ID, so a grant requiring one fails closed.

## Provision a package

Call `packages.create` with the repository’s verified caller and the package name, access, and publisher. For a Jive pipeline, the trusted publisher names the GitHub repository, the caller’s `pipeline.yml`, and its deploy environment.

```ts
const answer = await ctx.runAction(components.packageRegistryNpm.packages.create, {
  connection,
  caller: { organization, holder: `repository:${repositoryId}` },
  spec: {
    name: "@example/site",
    access: "public",
    publishers: [{
      repository: { owner: "example", name: "site" },
      workflowFile: "pipeline.yml",
      environment: "latest",
    }],
  },
});
```

The component checks that the connected account maintains an existing package, then reserves the package for the repository before any registry write. It publishes a `0.0.0` placeholder when the package is missing. If npm accepts a publisher but the worker loses its claim, the reservation stays with the repository and a retry reconciles the publisher from npm. Only a completed provisioning is listed as ready for publishing. A concurrent call returns `inProgress` while another worker holds the claim.

The component keeps a publisher that has published or one it registered within the past 47 hours. It replaces an older unvalidated publisher because npm expires configurations after two days without a first publish. The app derives the publisher repository, workflow, and environment from verified context. Scope listings require an account holder with a grant. The app must restrict that call to organization administrators.

A guarded write asks the installing deployment to sign with the organization's passkey. The connector fetches npm's security-key page, posts the WebAuthn assertion npm's own page posts, and resubmits the write with the one-time result. It does not hold the key. The deployment signs at `POST /org-passkey/npm`: the body is `{ organizationId, keyVersion, sealed }`, sealed under that deployment's `CONNECTION_KEY` with binding `npm-org-passkey:<organizationId>`. The plaintext is `{ organizationId, rpId, challenge, exp }`, and the response is `{ credentialId, signature }` where `signature` is raw ECDSA `r‖s`. When the page is a challenge, or the deployment has no passkey, the write returns `passkeyApproval` with the page and the keychain reference, when the connection has one. `trustSetup` does the same for a batch of trusted publishers and, while it is still waiting on that page, includes `rpId`. The token for the connected account stays sealed in the component between calls. `packages.get`, `list`, `update`, and `remove` use the same grant gate. npm requires a person to unpublish a package or create or remove an organization.

## Publish from a job

The installing server calls `verifyNpmPublishJob` with the authenticated Jive-audience identity and the GitHub Actions ID token for audience `npm:registry.npmjs.org`. This verifies that the immutable owner and repository IDs and the job match. Both identities must name the shared deploy workflow on a protected main branch, a GitHub-hosted runner, and a push or manual run. The npm token must also carry a valid expiration.

For each publish invocation, the server calls `connection.issue` with the verified repository and a `package:publish` grant for the exact package. The connector requires a ready repository binding and checks the signed npm identity before the exchange. npm decides whether the package’s trusted publisher accepts that job. A successful exchange returns `NPM_TOKEN` and its expiry for use by that publish invocation.

A missing or invalid identity returns `refused`. A verified job whose package has no accepting publisher returns `unavailable`. Either result stops that publish. The component uses the connected account to provision a new package and to register or renew publishers. [npm trusted publishing documentation](https://docs.npmjs.com/trusted-publishers/)

An installing organization can use `trustSetup` with `firstRelease: true` for one package with an exact repository publish grant. This starts a separate owner approval session. After npm signs in the owner, the component checks that the package is missing, reserves its name for that repository, and uses the sealed web session to publish `0.0.0`. On a retry it resumes a package already published under that reservation. The usual publisher registration and readback follow. The owner-facing wrapper must pin the target and pass the same `firstRelease` flag to start, poll, and cancel.

## Moving from jive-connector-package-registry-npm

This package was published as `jive-connector-package-registry-npm` up to 0.8.1. `jive-connector-npm` 0.1.0 is that component on `jive-abstract-connector` 0.10.0. A sign-in now names the resource types it enables, as described above. The connection functions `offers`, `request`, `exportSealed` and `importSealed` are new. The component is still named `packageRegistryNpm`. So a consumer that swaps the package keeps its `packages` and `provisioningClaims` tables, its sealed connections and grants, and every connection address of the form `packageRegistryNpm:<id>`. No data moves.

An organization server built on `jive-abstract-organization`'s `installConnectors` changes four lines. Its sign-in sends the selected resource types only for a connector marked `requestedResources: true`:

```diff
 // package.json
-"jive-connector-package-registry-npm": "0.8.1",
+"jive-connector-npm": "0.1.0",

 // convex.config.ts: the components key, the mount name, stays packageRegistryNpm
-import npm from "jive-connector-package-registry-npm/convex.config.js"
+import npm from "jive-connector-npm/convex.config.js"

 // installed.ts
-import { npmIdentity } from "jive-connector-package-registry-npm"
+import { npmIdentity } from "jive-connector-npm"
-  { mount: "packageRegistryNpm", identity: npmIdentity },
+  { mount: "packageRegistryNpm", identity: npmIdentity, requestedResources: true },
```

A server that connects npm with a token it was given keeps `jive-connector-package-registry-npm`, because this package refuses such tokens. That includes `@jive-sh/server`, whose CLI stores a pasted npm token, and any organization that connects npm from a pipeline variable (`jive.organization.connect`).

## Verify locally

The component tests use in-memory Convex and a loopback registry and signing key set. They cover the device sign-in, which resource types a token covers, permission checks, repository binding, retained rows, provisioning claims, and exchange results. The `jive-connector cicd audit` hook installs the packed component into the example app and pushes it to a local Convex backend. `test/registry.test.ts` then calls the component through that app inside Convex's runtime.
