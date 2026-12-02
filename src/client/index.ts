/** What an installing app needs besides the component: the credential blob, and the audience npm's exchange wants. */
export { npmBlob, type NpmBlob } from "../blob";
export { NPM_AUDIENCE, PIPELINE_WORKFLOW_FILE } from "../oidc";
export { verifyNpmPublishJob } from "../component/npm/githubIdToken";
export { npmIdentity } from "../identity";
