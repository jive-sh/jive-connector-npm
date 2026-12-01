/** The audience npm's exchange requires of a job's ID token (https://docs.npmjs.com/trusted-publishers). */
export const NPM_AUDIENCE = "npm:registry.npmjs.org";

/**
 * The only workflow file whose ID token is exchanged. A publisher is registered for the workflow its caller names,
 * so one registered for another file still publishes at npm, but not with a token from here.
 */
export const PIPELINE_WORKFLOW_FILE = "pipeline.yml";
