/** What an installing app needs besides the component: the credential blob, passkey setup/signing helpers, and npm's OIDC audience. */
export { npmBlob, type NpmBlob } from "../blob";
export {
  approveNpmSecurityKey,
  isNpmAccountName,
  NPM_RP_ID,
  npmPasskeySetupInstructions,
  npmPasskeySetupOf,
  npmTfaSettingsUrl,
  type NpmPasskeySetup,
  type NpmSecurityKeyChallenge,
  type NpmSecurityKeyResult,
  type NpmSecurityKeySigner,
} from "../npmSecurityKey";
export { NPM_AUDIENCE, PIPELINE_WORKFLOW_FILE } from "../oidc";
export { verifyNpmPublishJob } from "../component/npm/githubIdToken";
export { npmIdentity } from "../identity";
export {
  GITHUB_ACTIONS_OIDC_HOST,
  MAX_WORKER_ALLOWED_HOSTS,
  NPM_ALLOWED_HOSTS,
  NPM_REGISTRY_HOST,
  NPM_WEB_HOST,
  NPM_WORKER_COMPATIBILITY_DATE,
  NPM_WORKER_MANIFEST,
  isAllowedNpmHost,
  isAllowedNpmUrl,
  isSafePublicHostname,
  isValidAllowedHost,
  matchesAllowedHost,
  type NpmWorkerManifest,
} from "../worker-manifest";
