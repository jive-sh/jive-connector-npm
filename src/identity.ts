import type { ConnectorIdentity } from "jive-abstract-connector";
import { NPM_RP_ID } from "./npmSecurityKey";

/**
 * The server opens npm's browser login and polls the registry from this component. npm guards writes with the account's
 * security key, so the organization's passkey signs for npm's site and no other when this connector asks.
 */
export const npmIdentity = {
  system: "npm",
  name: "npm",
  connectHosts: ["app"],
  signIn: {
    _tag: "Offered",
    canonicalType: "account",
    label: "Account (device sign-in)",
    description: "Sign in with your npm account in the browser.",
    declaration: {
      signInHost: "npmjs.com",
      deviceCodeHasUserCode: false,
      inputs: [],
      steps: [{ kind: "device-code" }, { kind: "done" }],
    },
  },
  reach: "account",
  passkeySites: [NPM_RP_ID],
} as const satisfies ConnectorIdentity & { readonly connectHosts: ReadonlyArray<string> };
