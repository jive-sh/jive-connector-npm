/** What an installing app needs besides the component: the credential blob, passkey setup/signing helpers, and npm's OIDC audience. */
export { npmBlob, type NpmBlob } from "../blob";
export {
  approveNpmSecurityKey,
  isNpmAccountName,
  isPasskeySignerHandle,
  NPM_RP_ID,
  npmPasskeySetup,
  npmPasskeySetupInstructions,
  npmTfaSetupUrl,
  type NpmPasskeySetup,
  type NpmSecurityKeyResult,
  type NpmSecurityKeySign,
  type NpmSecurityKeySigner,
  type OrgPasskeySignArgs,
  type OrgPasskeySignerHandle,
  type OrgPasskeySignResult,
} from "../npmSecurityKey";
export { NPM_AUDIENCE, PIPELINE_WORKFLOW_FILE } from "../oidc";
export { verifyNpmPublishJob } from "../component/npm/githubIdToken";
export { npmIdentity } from "../identity";
