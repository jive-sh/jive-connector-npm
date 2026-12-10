import type { ResourceTypeRef, SystemRequest } from "jive-abstract-connector";
import { packageRegistry } from "jive-abstract-resource-provider-package-registry";

/**
 * How long a session from npm's login lasts: "when you use `npm login` you'll receive a two-hour session token"
 * (https://github.blog/changelog/2025-12-09-npm-classic-tokens-revoked-session-based-auth-and-cli-token-management-now-available/).
 */
export const NPM_SESSION_MINUTES = 120;

/**
 * Every resource type the connector offers. npm's browser login signs in the whole account and takes no scope or
 * permission (https://docs.npmjs.com/cli/v12/commands/npm-login), so its session covers each type, and so did every
 * connection stored before resources could be checked.
 */
export const EVERY_RESOURCE_TYPE: ReadonlyArray<ResourceTypeRef> = Object.keys(packageRegistry.resourceTypes)
  .map((resourceType) => ({ provider: packageRegistry.kind, resourceType }));

/** What a sign-in asks npm for, whichever types are checked: npm's browser login has nothing narrower to ask for. */
export const credentialFor = (): { readonly request: SystemRequest; readonly warning: string } => ({
  request: { scopes: [], parameters: {} },
  warning: "This two-hour session acts as your npm account, with its permissions on packages and organizations, including any rights to publish packages, change who can publish them or unpublish them. npm may ask for your security key before a change.",
});
