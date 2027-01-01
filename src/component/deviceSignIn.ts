import { Option } from "effect";
import { defineDeviceSignIn, DeviceVerification, type DeviceSignInAttempt } from "jive-abstract-connector";
import { npmBlob } from "../blob";
import { api } from "./_generated/api";
import { env } from "./_generated/server";
import { connector } from "./connector";
import { registryUrlOf } from "./npm/registryUrl";
import { beginWebLogin, endWebSession, NPM_LOGIN_ORIGIN, pollWebLogin } from "./npm/webLogin";

const npmRegistryUrl = (): string =>
  Option.getOrThrowWith(registryUrlOf(Option.fromUndefinedOr(env.NPM_REGISTRY_URL)), () => new Error("The npm registry URL is unavailable."));

const deviceSignIn = defineDeviceSignIn({
  system: "npm",
  name: "npm",
  verification: DeviceVerification.Page({ url: NPM_LOGIN_ORIGIN }),
  maybeSealingKey: () => Option.fromUndefinedOr(env.CONNECTION_KEY),
  begin: async ({ requested }) => {
    const asked = connector.request(requested);
    if (asked.status === "refused") return asked;
    return Option.match(await beginWebLogin(npmRegistryUrl()), {
      onNone: () => ({ status: "failed" as const }),
      onSome: (grant) => ({ status: "granted" as const, grant }),
    });
  },
  approve: async (ctx, { organization, deviceCode, requested, method }): Promise<DeviceSignInAttempt> => {
    const maybeResult = await pollWebLogin(deviceCode, npmRegistryUrl()).then(
      (polled) => Option.some(polled),
      () => Option.none(),
    );
    if (Option.isNone(maybeResult)) return { status: "retry", extraMs: 0 };
    const result = maybeResult.value;
    if (result.status === "pending") return { status: "retry", extraMs: result.extraMs };
    if (result.status === "expired") return result;
    const blob = npmBlob({ token: result.token, endable: true, maybeSessionExpiresAt: Option.some(result.expiresAt), maybePasskeyId: Option.none() });
    const maybeAnswer = await ctx.runAction(api.connection.connect, { organization, reach: ["*"], requested, blob, method }).then(
      (connected) => Option.some(connected),
      () => Option.none(),
    );
    if (Option.isNone(maybeAnswer)) return { status: "refused", reason: "npm could not complete the sign-in." };
    const answer = maybeAnswer.value;
    if (answer.status === "connected") {
      return {
        status: "connected",
        account: answer.account.name,
        maybeConnectionId: Option.some(answer.connection),
        maybePreviousNotEnded:
          "previousNotEnded" in answer && typeof answer.previousNotEnded === "string" ? Option.some(answer.previousNotEnded) : Option.none(),
      };
    }
    await endWebSession(result.token, npmRegistryUrl()).catch(() => false);
    return answer;
  },
});

export const { start, reserve, cancelStart, activate, poll, claim, finishPoll, present } = deviceSignIn;
