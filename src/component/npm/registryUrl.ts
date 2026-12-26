import { Option } from "effect";
import { env } from "../_generated/server";

/** The registry this component acts on: npm's own, unless the installing app names another. */
export const npmRegistryUrl = (): string => Option.getOrElse(Option.fromUndefinedOr(env.NPM_REGISTRY_URL), () => "https://registry.npmjs.org");
