# jive-connector-package-registry-npm

A Jive connector to npm. Install it as a Convex component to provision packages and trusted publishers through an organization’s sealed npm connection. A deploy job can exchange its GitHub Actions identity for an npm token limited to one package.

## Install

Import `npmIdentity` from the package root for the system and display name. Its app and extension connect host list is empty. Jive's server connects npm through its CLI.

```ts
import { defineApp } from "convex/server";
import { v } from "convex/values";
import npm from "jive-connector-package-registry-npm/convex.config.js";

const app = defineApp({ env: { CONNECTION_KEY: v.optional(v.string()) } });
app.use(npm, { env: { CONNECTION_KEY: app.env.CONNECTION_KEY } });
export default app;
```

The component uses the name `packageRegistryNpm`. Keeping this name when replacing the previous component preserves the `packages` and `provisioningClaims` tables. Set `CONNECTION_KEY` on the installing deployment before connecting an account. The connector expects a key version followed by a colon and the base64 encoding of 32 random bytes.

## Connect and grant access

The installing app verifies the caller’s organization and role. An organization administrator connects an npm account using `connection.connect` with the organization ID, the allowed npm scopes, and a credential blob from the package’s `npmBlob` helper. The component checks the token with npm and seals it in storage. The resulting connection ID identifies the connection when calling the component.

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

## Verify locally

The component tests use in-memory Convex and a loopback registry and signing key set. They cover permission checks, repository binding, retained rows, provisioning claims, and exchange results. The example app installs the packed component through the `jive-connector-package-registry` audit hook.
