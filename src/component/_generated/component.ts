/* eslint-disable */
/**
 * Generated `ComponentApi` utility.
 *
 * THIS CODE IS AUTOMATICALLY GENERATED.
 *
 * To regenerate, run `npx convex dev`.
 * @module
 */

import type { FunctionReference } from "convex/server";

/**
 * A utility for referencing a Convex component's exposed API.
 *
 * Useful when expecting a parameter like `components.myComponent`.
 * Usage:
 * ```ts
 * async function myFunction(ctx: QueryCtx, component: ComponentApi) {
 *   return ctx.runQuery(component.someFile.someQuery, { ...args });
 * }
 * ```
 */
export type ComponentApi<Name extends string | undefined = string | undefined> =
  {
    connection: {
      allow: FunctionReference<
        "mutation",
        "internal",
        {
          connection: string;
          grants: Array<{
            immutableId?: string;
            instance: string;
            permission: string;
            resourceType: string;
          }>;
          holder: string;
          organization: string;
        },
        null,
        Name
      >;
      completeSetupStep: FunctionReference<
        "action",
        "internal",
        {
          connection: string;
          organization: string;
          sshPublicKey?: string;
          step: string;
        },
        | { status: "completed" }
        | { status: "missing" }
        | { reason: string; status: "refused" },
        Name
      >;
      configurePasskeySigner: FunctionReference<
        "mutation",
        "internal",
        { key: string; organization: string; signer: string },
        null,
        Name
      >;
      connect: FunctionReference<
        "action",
        "internal",
        {
          blob: string;
          method?: string;
          organization: string;
          reach: Array<string>;
          requested: Array<{ provider: string; resourceType: string }>;
        },
        | {
            account: { id: string; name: string };
            connection: string;
            previousNotEnded?: string;
            status: "connected";
          }
        | { reason: string; status: "refused" },
        Name
      >;
      disconnect: FunctionReference<
        "action",
        "internal",
        {
          connection: string;
          forgetUnreadable?: boolean;
          organization: string;
        },
        | { notEnded?: string; status: "disconnected" }
        | { status: "missing" }
        | { reason: string; status: "refused" },
        Name
      >;
      exportSealed: FunctionReference<
        "query",
        "internal",
        { connection: string; organization: string },
        {
          account: { id: string; name: string };
          expiresAt: number | null;
          keyVersion: number;
          organization: string;
          reach: Array<string>;
          refreshable: boolean;
          resources: Array<{ provider: string; resourceType: string }>;
          sealed: string;
          system: string;
          uses?: Array<{ organization: string; reach: Array<string> }>;
        } | null,
        Name
      >;
      forOrganization: FunctionReference<
        "query",
        "internal",
        { organization: string },
        Array<{
          account: { id: string; name: string };
          connection: string;
          expiresAt: number | null;
          method?: string;
          resources: Array<{ provider: string; resourceType: string }>;
          setup: Array<
            | {
                _tag: "OrganizationPasskey";
                completedAt?: number;
                instructions: string;
                rpId: string;
                signerConfigured: boolean;
                step: string;
                url?: string;
              }
            | {
                _tag: "OrganizationSshKey";
                canAutomate?: boolean;
                completedAt?: number;
                instructions: string;
                keyTitle: string;
                sshPublicKey?: string;
                step: string;
                url?: string;
              }
          >;
          status:
            | { _tag: "Connected" }
            | { _tag: "SetupIncomplete"; missing: Array<string> }
            | { _tag: "SignInExpired" };
        }>,
        Name
      >;
      importSealed: FunctionReference<
        "action",
        "internal",
        {
          account: { id: string; name: string };
          expiresAt: number | null;
          fromSystem: string;
          keyVersion: number;
          method?: string;
          organization: string;
          reach: Array<string>;
          refreshable: boolean;
          resources: Array<{ provider: string; resourceType: string }>;
          sealed: string;
          uses?: Array<{ organization: string; reach: Array<string> }>;
        },
        | {
            account: { id: string; name: string };
            connection: string;
            previousNotEnded?: string;
            status: "connected";
          }
        | { reason: string; status: "refused" },
        Name
      >;
      issue: FunctionReference<
        "action",
        "internal",
        {
          caller: { holder: string; organization: string };
          connection: string;
          grant: {
            immutableId?: string;
            instance: string;
            permission: string;
            resourceType: string;
          };
          job: {
            environment: string | null;
            idToken: string | null;
            repository: { id: string; name: string; owner: string };
            step: "context" | "build" | "deploy";
          };
        },
        | {
            expiresAt: number | null;
            status: "issued";
            variables: Record<string, string>;
          }
        | { reason: string; status: "unavailable" }
        | { reason: string; status: "refused" },
        Name
      >;
      ofOrganization: FunctionReference<
        "query",
        "internal",
        { organization: string },
        | { connection: string; status: "connected" }
        | { status: "missing" }
        | { reason: string; status: "refused" },
        Name
      >;
      options: FunctionReference<
        "query",
        "internal",
        {},
        Array<{
          canonicalType?: string;
          description: string;
          deviceCodeHasUserCode?: boolean;
          id: string;
          inputs: Array<{
            description?: string;
            file?: boolean;
            input:
              | { _tag: "FreeText" }
              | { _tag: "Choice"; options: Array<string> };
            label?: string;
            multiline?: boolean;
            name: string;
            optional?: boolean;
            secret?: boolean;
          }>;
          instructions?: string;
          label: string;
          setupSteps?: Array<
            | {
                _tag: "OrganizationPasskey";
                methods?: Array<string>;
                rpId: string;
                step: string;
              }
            | {
                _tag: "OrganizationSshKey";
                canAutomate?: boolean;
                host?: string;
                methods?: Array<string>;
                step: string;
              }
          >;
          signInHost?: string;
          steps: Array<{ kind: "device-code" | "oauth-pkce" | "done" }>;
        }>,
        Name
      >;
      pollSetupStep: FunctionReference<
        "action",
        "internal",
        {
          connection: string;
          organization: string;
          requestId: string;
          sshPublicKey?: string;
          step: string;
        },
        | {
            requestId: string;
            status: "waiting";
            step:
              | {
                  expiresAt: number;
                  kind: "device-code";
                  pollAfterMs: number;
                  userCode: string;
                  verificationUrl: string;
                  verificationUrlComplete?: string;
                }
              | {
                  authorizationUrl: string;
                  expiresAt: number;
                  kind: "oauth-pkce";
                  pollAfterMs: number;
                };
          }
        | { status: "completed" }
        | { status: "missing" }
        | { reason: string; status: "refused" },
        Name
      >;
      request: FunctionReference<
        "query",
        "internal",
        {
          method?: string;
          replacing?: { connection: string; organization: string };
          requested: Array<{ provider: string; resourceType: string }>;
        },
        | {
            request: {
              parameters: Record<string, string>;
              scopes: Array<string>;
            };
            status: "ready";
            warning: string;
          }
        | { reason: string; status: "refused" },
        Name
      >;
      schema: FunctionReference<
        "query",
        "internal",
        {},
        Array<{
          provider: string;
          resourceTypes: Array<{
            changes: any;
            description: string;
            events?: Array<{ description: string; name: string; payload: any }>;
            idParts?: Array<string>;
            label: string;
            module: string;
            name: string;
            operations: Array<{
              args: Record<string, { fieldType: any; optional: boolean }>;
              authorizeAt?: "createdIn";
              execution?: "action" | "mutation" | "query";
              idArguments: Array<{
                argument: string;
                permission: string;
                resourceType: string;
              }>;
              name: string;
              requires: string;
              returns: any;
              watchable?: boolean;
            }>;
            parent: any;
            permissionCapabilities?: Record<string, Array<string>>;
            permissions: Array<string>;
            requires: {
              create: string;
              get: string;
              list: string;
              remove: string;
              update: string;
            };
            resource: any;
            setup?: {
              args: Record<string, { fieldType: any; optional: boolean }>;
              authorizeAt?: "createdIn";
              requires: string;
              resourceArguments: Array<{
                argument: string;
                optional: boolean;
                provider: string;
                resourceType: string;
              }>;
              returns: any;
            };
            spec: any;
          }>;
        }>,
        Name
      >;
      setupSteps: FunctionReference<
        "query",
        "internal",
        {},
        Array<
          | {
              _tag: "OrganizationPasskey";
              methods?: Array<string>;
              rpId: string;
              step: string;
            }
          | {
              _tag: "OrganizationSshKey";
              canAutomate?: boolean;
              host?: string;
              methods?: Array<string>;
              step: string;
            }
        >,
        Name
      >;
      startSetupStep: FunctionReference<
        "action",
        "internal",
        {
          connection: string;
          organization: string;
          sshPublicKey?: string;
          step: string;
        },
        | {
            requestId: string;
            status: "waiting";
            step:
              | {
                  expiresAt: number;
                  kind: "device-code";
                  pollAfterMs: number;
                  userCode: string;
                  verificationUrl: string;
                  verificationUrlComplete?: string;
                }
              | {
                  authorizationUrl: string;
                  expiresAt: number;
                  kind: "oauth-pkce";
                  pollAfterMs: number;
                };
          }
        | { status: "completed" }
        | { status: "missing" }
        | { reason: string; status: "refused" },
        Name
      >;
      status: FunctionReference<
        "query",
        "internal",
        { connection: string; organization: string },
        | {
            account: { id: string; name: string };
            expiresAt: number | null;
            status: "connected";
          }
        | { status: "missing" },
        Name
      >;
      types: FunctionReference<
        "query",
        "internal",
        {},
        Array<{ permissions: Array<string>; provider: string; type: string }>,
        Name
      >;
    };
    deviceSignIn: {
      poll: FunctionReference<
        "action",
        "internal",
        {
          organization?: string;
          owner: string;
          requestId: string;
          uses: Array<{ organization: string; reach: Array<string> }>;
        },
        | { pollAfterMs: number; status: "pending" }
        | {
            account: string;
            connectionId?: string;
            previousNotEnded?: string;
            status: "connected";
          }
        | { reason: string; status: "denied" }
        | { status: "expired" }
        | { reason: string; status: "refused" },
        Name
      >;
      present: FunctionReference<
        "query",
        "internal",
        { organization: string; owner: string; requestId: string },
        {
          expiresAt: number;
          pollAfterMs: number;
          requestId: string;
          status: "started";
          userCode: string;
          verificationUrl: string;
          verificationUrlComplete?: string;
        } | null,
        Name
      >;
      start: FunctionReference<
        "action",
        "internal",
        {
          inputs?: Record<string, string>;
          method?: string;
          organization: string;
          owner: string;
          requested: Array<{ provider: string; resourceType: string }>;
        },
        | {
            expiresAt: number;
            pollAfterMs: number;
            requestId: string;
            status: "started";
            userCode: string;
            verificationUrl: string;
            verificationUrlComplete?: string;
          }
        | { reason: string; status: "refused" },
        Name
      >;
    };
    organizations: {
      create: FunctionReference<
        "action",
        "internal",
        {
          caller: { holder: string; organization: string };
          connection: string;
          spec: { name: string };
        },
        | { resource: { id: string; name: string }; status: "ready" }
        | { retryAfterSeconds: number; status: "inProgress" }
        | { reason: string; status: "personNeeded"; url: string }
        | {
            passkeyId?: string;
            reason: string;
            rpId: string;
            status: "passkeyApproval";
            url: string;
          }
        | { reason: string; status: "refused" },
        Name
      >;
      get: FunctionReference<
        "action",
        "internal",
        {
          caller: { holder: string; organization: string };
          connection: string;
          id: string;
        },
        | { resource: { id: string; name: string }; status: "found" }
        | { status: "missing" }
        | { reason: string; status: "refused" },
        Name
      >;
      list: FunctionReference<
        "action",
        "internal",
        {
          caller: { holder: string; organization: string };
          connection: string;
          parent: {};
        },
        | { resources: Array<{ id: string; name: string }>; status: "listed" }
        | { reason: string; status: "refused" },
        Name
      >;
      remove: FunctionReference<
        "action",
        "internal",
        {
          caller: { holder: string; organization: string };
          connection: string;
          id: string;
        },
        | { status: "removed" }
        | { status: "missing" }
        | { reason: string; status: "personNeeded"; url: string }
        | { reason: string; status: "refused" },
        Name
      >;
      update: FunctionReference<
        "action",
        "internal",
        {
          caller: { holder: string; organization: string };
          changes: {};
          connection: string;
          id: string;
        },
        | { resource: { id: string; name: string }; status: "ready" }
        | { retryAfterSeconds: number; status: "inProgress" }
        | { reason: string; status: "personNeeded"; url: string }
        | {
            passkeyId?: string;
            reason: string;
            rpId: string;
            status: "passkeyApproval";
            url: string;
          }
        | { reason: string; status: "refused" }
        | { status: "missing" },
        Name
      >;
    };
    packages: {
      create: FunctionReference<
        "action",
        "internal",
        {
          caller: { holder: string; organization: string };
          connection: string;
          spec: {
            access: "public" | "restricted";
            name: string;
            publishers: Array<{
              environment: string;
              repository: { name: string; owner: string };
              workflowFile: string;
            }>;
          };
        },
        | {
            resource: {
              access: "public" | "restricted";
              id: string;
              name: string;
              publishers: Array<{
                environment: string;
                repository: { name: string; owner: string };
                status: "validated" | "unvalidated";
                workflowFile: string;
              }>;
            };
            status: "ready";
          }
        | { retryAfterSeconds: number; status: "inProgress" }
        | { reason: string; status: "personNeeded"; url: string }
        | {
            passkeyId?: string;
            reason: string;
            rpId: string;
            status: "passkeyApproval";
            url: string;
          }
        | { reason: string; status: "refused" },
        Name
      >;
      get: FunctionReference<
        "action",
        "internal",
        {
          caller: { holder: string; organization: string };
          connection: string;
          id: string;
        },
        | {
            resource: {
              access: "public" | "restricted";
              id: string;
              name: string;
              publishers: Array<{
                environment: string;
                repository: { name: string; owner: string };
                status: "validated" | "unvalidated";
                workflowFile: string;
              }>;
            };
            status: "found";
          }
        | { status: "missing" }
        | { reason: string; status: "refused" },
        Name
      >;
      list: FunctionReference<
        "action",
        "internal",
        {
          caller: { holder: string; organization: string };
          connection: string;
          parent: { scope: string };
        },
        | {
            resources: Array<{
              access: "public" | "restricted";
              id: string;
              name: string;
              publishers: Array<{
                environment: string;
                repository: { name: string; owner: string };
                status: "validated" | "unvalidated";
                workflowFile: string;
              }>;
            }>;
            status: "listed";
          }
        | { reason: string; status: "refused" },
        Name
      >;
      remove: FunctionReference<
        "action",
        "internal",
        {
          caller: { holder: string; organization: string };
          connection: string;
          id: string;
        },
        | { status: "removed" }
        | { status: "missing" }
        | { reason: string; status: "personNeeded"; url: string }
        | { reason: string; status: "refused" },
        Name
      >;
      setup: FunctionReference<
        "action",
        "internal",
        {
          access?: "public" | "restricted";
          caller: { holder: string; organization: string };
          connection: string;
          environment?: string;
          id: string;
          repository: {
            id: string;
            immutableId?: string;
            parts?: Record<string, string>;
            provider: "git-host";
            resourceType: "repository";
            system?: string;
          };
          workflowFile?: string;
        },
        | {
            resource: {
              access: "public" | "restricted";
              id: string;
              name: string;
              publishers: Array<{
                environment: string;
                repository: { name: string; owner: string };
                status: "validated" | "unvalidated";
                workflowFile: string;
              }>;
            };
            status: "ready";
          }
        | { retryAfterSeconds: number; status: "inProgress" }
        | { reason: string; status: "personNeeded"; url: string }
        | {
            passkeyId?: string;
            reason: string;
            rpId: string;
            status: "passkeyApproval";
            url: string;
          }
        | { reason: string; status: "refused" }
        | { reason: string; status: "refused" },
        Name
      >;
      update: FunctionReference<
        "action",
        "internal",
        {
          caller: { holder: string; organization: string };
          changes: {
            access?: "public" | "restricted";
            publishers?: Array<{
              environment: string;
              repository: { name: string; owner: string };
              workflowFile: string;
            }>;
          };
          connection: string;
          id: string;
        },
        | {
            resource: {
              access: "public" | "restricted";
              id: string;
              name: string;
              publishers: Array<{
                environment: string;
                repository: { name: string; owner: string };
                status: "validated" | "unvalidated";
                workflowFile: string;
              }>;
            };
            status: "ready";
          }
        | { retryAfterSeconds: number; status: "inProgress" }
        | { reason: string; status: "personNeeded"; url: string }
        | {
            passkeyId?: string;
            reason: string;
            rpId: string;
            status: "passkeyApproval";
            url: string;
          }
        | { reason: string; status: "refused" }
        | { status: "missing" },
        Name
      >;
    };
    passkeyReference: {
      note: FunctionReference<
        "mutation",
        "internal",
        { organization: string; passkeyId: string },
        null,
        Name
      >;
    };
    resource: {
      instanceId: FunctionReference<
        "query",
        "internal",
        { packageName: string },
        null | string,
        Name
      >;
      packagesOfCodeRepositories: FunctionReference<
        "query",
        "internal",
        { codeRepositoryIds: Array<string> },
        Array<{
          codeRepositoryId: string;
          lastProvisionedAt: number;
          packageName: string;
        }>,
        Name
      >;
    };
    trustData: {
      active: FunctionReference<
        "query",
        "internal",
        {
          connection: string;
          firstRelease?: true;
          organization: string;
          owner: string;
        },
        any,
        Name
      >;
      ensureAuditedGrants: FunctionReference<
        "mutation",
        "internal",
        {
          connection: string;
          organization: string;
          targets: Array<{
            environment: string;
            packageName: string;
            repository: { name: string; owner: string };
            repositoryId: string;
          }>;
        },
        number,
        Name
      >;
      targets: FunctionReference<
        "query",
        "internal",
        {
          connection: string;
          organization: string;
          targets: Array<{
            environment: string;
            packageName: string;
            repository: { name: string; owner: string };
            repositoryId: string;
          }>;
        },
        any,
        Name
      >;
    };
    trustSetup: {
      cancel: FunctionReference<
        "action",
        "internal",
        {
          connection: string;
          firstRelease?: true;
          organization: string;
          owner: string;
          requestId: string;
        },
        boolean,
        Name
      >;
      poll: FunctionReference<
        "action",
        "internal",
        {
          connection: string;
          firstRelease?: true;
          organization: string;
          owner: string;
          permitted: Array<{
            environment: string;
            packageName: string;
            repository: { name: string; owner: string };
            repositoryId: string;
          }>;
          requestId: string;
        },
        | {
            account: string;
            count: number;
            passkeyId?: string;
            pollAfterMs: number;
            requestId: string;
            rpId?: string;
            status: "waiting";
            url: string;
          }
        | {
            account: string;
            count: number;
            pollAfterMs: number;
            requestId: string;
            status: "working";
          }
        | { status: "done" }
        | { reason: string; status: "refused" },
        Name
      >;
      start: FunctionReference<
        "action",
        "internal",
        {
          connection: string;
          firstRelease?: true;
          organization: string;
          owner: string;
          targets: Array<{
            environment: string;
            packageName: string;
            repository: { name: string; owner: string };
            repositoryId: string;
          }>;
        },
        | {
            account: string;
            count: number;
            passkeyId?: string;
            pollAfterMs: number;
            requestId: string;
            rpId?: string;
            status: "waiting";
            url: string;
          }
        | {
            account: string;
            count: number;
            pollAfterMs: number;
            requestId: string;
            status: "working";
          }
        | { status: "done" }
        | { reason: string; status: "refused" },
        Name
      >;
    };
  };
