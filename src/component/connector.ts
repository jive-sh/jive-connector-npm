import { Option } from "effect";
import { connectionOptionsOf, defineConnector } from "jive-abstract-connector";
import { packageRegistry } from "jive-resource-provider-package-registry";
import { npmIdentity } from "../identity";
import { env } from "./_generated/server";
import { npmSystem, type NpmToken } from "./system";

/** npm's connector: every function checks organization, reach and enabled types, then runs this component's npm code with the sealed token open. */
export const connector: ReturnType<typeof defineConnector<readonly [typeof packageRegistry], NpmToken>> = defineConnector({
  providers: [packageRegistry],
  connectionOptions: connectionOptionsOf(npmIdentity.signIn),
  system: npmSystem,
  requireAccountActivation: () => Option.contains(Option.fromUndefinedOr(env.REQUIRE_ACCOUNT_ACTIVATION), "true"),
});
