import { defineDeviceSignIn, type DeviceSignInAttempt } from "jive-abstract-connector";
import { npmBlob } from "../blob";
import { api } from "./_generated/api";
import { env } from "./_generated/server";
import { connector } from "./connector";
import { beginWebLogin, endWebSession, NPM_LOGIN_ORIGIN, pollWebLogin } from "./npm/webLogin";

const deviceSignIn = defineDeviceSignIn({
  system: "npm", name: "npm", verificationUrl: NPM_LOGIN_ORIGIN,
  sealingKey: () => env.CONNECTION_KEY,
  begin: async ({ requested }) => {
    const asked = connector.request(requested);
    if (asked.status === "refused") return asked;
    return await beginWebLogin(env.NPM_REGISTRY_URL);
  },
  approve: async (ctx, { organization, deviceCode, requested }): Promise<DeviceSignInAttempt> => {
    const result = await pollWebLogin(deviceCode, env.NPM_REGISTRY_URL).catch(() => null);
    if (result === null) return { status: "retry", extraMs: 0 };
    if (result.status === "pending") return { status: "retry", extraMs: result.extraMs };
    if (result.status === "expired") return result;
    const answer = await ctx.runAction(api.connection.connect, {
      organization, reach: ["*"], requested, blob: npmBlob({ token: result.token, endable: true, sessionExpiresAt: result.expiresAt }),
    }).catch(() => null);
    if (answer?.status === "connected") return { status: "connected", account: answer.account.name, connectionId: answer.connection };
    if (answer !== null) await endWebSession(result.token, env.NPM_REGISTRY_URL).catch(() => false);
    return answer ?? { status: "refused", reason: "npm could not complete the sign-in." };
  },
});

export const { start, reserve, cancelStart, activate, poll, claim, finishPoll, present } = deviceSignIn;
