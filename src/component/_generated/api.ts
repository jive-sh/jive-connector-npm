/* eslint-disable */
/**
 * Generated `api` utility.
 *
 * THIS CODE IS AUTOMATICALLY GENERATED.
 *
 * To regenerate, run `npx convex dev`.
 * @module
 */

import type * as claims from "../claims.js";
import type * as connection from "../connection.js";
import type * as connector from "../connector.js";
import type * as deviceSignIn from "../deviceSignIn.js";
import type * as npm_credential from "../npm/credential.js";
import type * as npm_githubIdToken from "../npm/githubIdToken.js";
import type * as npm_impl from "../npm/impl.js";
import type * as npm_interface from "../npm/interface.js";
import type * as npm_names from "../npm/names.js";
import type * as npm_orgPasskey from "../npm/orgPasskey.js";
import type * as npm_registryUrl from "../npm/registryUrl.js";
import type * as npm_tarball from "../npm/tarball.js";
import type * as npm_webLogin from "../npm/webLogin.js";
import type * as organizations from "../organizations.js";
import type * as packages from "../packages.js";
import type * as passkeyReference from "../passkeyReference.js";
import type * as placeholder from "../placeholder.js";
import type * as publisherPlan from "../publisherPlan.js";
import type * as resource from "../resource.js";
import type * as system from "../system.js";
import type * as trustData from "../trustData.js";
import type * as trustSetup from "../trustSetup.js";
import type * as trustState from "../trustState.js";
import type * as validators from "../validators.js";

import type {
  ApiFromModules,
  FilterApi,
  FunctionReference,
} from "convex/server";
import { anyApi, componentsGeneric } from "convex/server";

const fullApi: ApiFromModules<{
  claims: typeof claims;
  connection: typeof connection;
  connector: typeof connector;
  deviceSignIn: typeof deviceSignIn;
  "npm/credential": typeof npm_credential;
  "npm/githubIdToken": typeof npm_githubIdToken;
  "npm/impl": typeof npm_impl;
  "npm/interface": typeof npm_interface;
  "npm/names": typeof npm_names;
  "npm/orgPasskey": typeof npm_orgPasskey;
  "npm/registryUrl": typeof npm_registryUrl;
  "npm/tarball": typeof npm_tarball;
  "npm/webLogin": typeof npm_webLogin;
  organizations: typeof organizations;
  packages: typeof packages;
  passkeyReference: typeof passkeyReference;
  placeholder: typeof placeholder;
  publisherPlan: typeof publisherPlan;
  resource: typeof resource;
  system: typeof system;
  trustData: typeof trustData;
  trustSetup: typeof trustSetup;
  trustState: typeof trustState;
  validators: typeof validators;
}> = anyApi as any;

/**
 * A utility for referencing Convex functions in your app's public API.
 *
 * Usage:
 * ```js
 * const myFunctionReference = api.myModule.myFunction;
 * ```
 */
export const api: FilterApi<
  typeof fullApi,
  FunctionReference<any, "public">
> = anyApi as any;

/**
 * A utility for referencing Convex functions in your app's internal API.
 *
 * Usage:
 * ```js
 * const myFunctionReference = internal.myModule.myFunction;
 * ```
 */
export const internal: FilterApi<
  typeof fullApi,
  FunctionReference<any, "internal">
> = anyApi as any;

export const components = componentsGeneric() as unknown as {};
