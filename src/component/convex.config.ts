import { defineComponent } from "convex/server";
import { v } from "convex/values";

export default defineComponent("packageRegistryNpm", {
  env: {
    /** The registry to act on; https://registry.npmjs.org when absent. */
    NPM_REGISTRY_URL: v.optional(v.string()),
    /** The key every connection is sealed under, `<version>:<base64 of 32 bytes>`; without it nothing is stored or opened. */
    CONNECTION_KEY: v.optional(v.string()),
    REQUIRE_ACCOUNT_ACTIVATION: v.optional(v.literal("true")),
    /** GitHub's key set a job's ID token is checked against; GitHub's own when absent (tests serve their own). */
    GITHUB_ACTIONS_JWKS_URL: v.optional(v.string()),
  },
});
