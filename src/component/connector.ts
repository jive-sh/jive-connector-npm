import { Option } from "effect";
import { defineConnector } from "jive-abstract-connector";
import { packageRegistry } from "jive-resource-provider-package-registry";
import { env } from "./_generated/server";
import { npmSystem, type NpmToken } from "./system";

/** npm's connector: every function runs the grant check, then this component's npm code with the sealed token open. */
export const connector: ReturnType<typeof defineConnector<readonly [typeof packageRegistry], NpmToken>> =
  defineConnector({
    providers: [packageRegistry], system: npmSystem,
    requireAccountActivation: () => Option.contains(Option.fromUndefinedOr(env.REQUIRE_ACCOUNT_ACTIVATION), "true"),
  });
