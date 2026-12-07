/** What an installing app needs besides the component: the credential blob, and the audience npm's exchange wants. */
export { npmBlob, type NpmBlob } from "../blob";
export { approveNpmSecurityKey, ORG_PASSKEY_NPM_PATH, type NpmSecurityKeySigner } from "../npmSecurityKey";
export { NPM_AUDIENCE, PIPELINE_WORKFLOW_FILE } from "../oidc";
export { verifyNpmPublishJob } from "../component/npm/githubIdToken";
export { npmIdentity } from "../identity";
