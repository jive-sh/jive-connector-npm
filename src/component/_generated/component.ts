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
      connect: FunctionReference<
        "action",
        "internal",
        {
          blob: string;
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
          resources: Array<{ provider: string; resourceType: string }>;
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
      offers: FunctionReference<
        "query",
        "internal",
        {},
        Array<{
          description: string;
          label: string;
          permissions: Array<string>;
          provider: string;
          resourceType: string;
        }>,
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
      request: FunctionReference<
        "query",
        "internal",
        {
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
            idParts?: Array<string>;
            label: string;
            module: string;
            name: string;
            operations: Array<{
              args: Record<string, { fieldType: any; optional: boolean }>;
              authorizeAt?: "createdIn";
              idArguments: Array<{
                argument: string;
                permission: string;
                resourceType: string;
              }>;
              name: string;
              requires: string;
              returns: any;
            }>;
            parent: any;
            permissions: Array<string>;
            requires: {
              create: string;
              get: string;
              list: string;
              remove: string;
              update: string;
            };
            resource: any;
            spec: any;
          }>;
        }>,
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
      configureSigner: FunctionReference<
        "mutation",
        "internal",
        {
          organization: string;
          passkeyId?: string;
          signerHandle: string | null;
        },
        null,
        Name
      >;
      markVerified: FunctionReference<
        "mutation",
        "internal",
        { connection: string; organization: string; passkeyId: string },
        | {
            account: string;
            connection: string;
            passkeyId: string;
            status: "verified";
            verifiedAt: number;
          }
        | { reason: string; status: "refused" },
        Name
      >;
      note: FunctionReference<
        "mutation",
        "internal",
        { organization: string; passkeyId: string },
        null,
        Name
      >;
      setupStatus: FunctionReference<
        "query",
        "internal",
        { connection: string; organization: string },
        | { status: "missing" }
        | {
            account: string;
            connection: string;
            instructions: string;
            passkeyId: string | null;
            rpId: string;
            signerConfigured: boolean;
            status: "ready";
            tfaSetupUrl: string | null;
            verified: boolean;
            verifiedAt: number | null;
          },
        Name
      >;
      setupStatuses: FunctionReference<
        "query",
        "internal",
        { organization: string },
        Array<{
          account: string;
          connection: string;
          instructions: string;
          passkeyId: string | null;
          rpId: string;
          signerConfigured: boolean;
          tfaSetupUrl: string | null;
          verified: boolean;
          verifiedAt: number | null;
        }>,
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
          passkeySignerHandle?: string;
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
