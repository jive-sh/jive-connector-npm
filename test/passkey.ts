import { verify } from "node:crypto";
import { actionGeneric, createFunctionHandle, makeFunctionReference } from "convex/server";
import { v } from "convex/values";
import { Option, Schema, pipe } from "effect";
import { Base64Url } from "effect/encoding";
import { NPM_RP_ID } from "../src/npmSecurityKey";
import { between, bodyOf, empty, json } from "./json";

/** npm's security-key page and the organization's passkey, which answers it. */

const PAGE = { headerName: "x-spiferack", hash: "manifest-1", name: "auth/webauthn-login" };
export const CHALLENGE = Base64Url.encode(Uint8Array.from({ length: 16 }, (_, index) => index + 1));

/** The page as npm serves it, its script given `context`. */
export const pageWith = (context: Readonly<Record<string, unknown>>): string =>
  `<!doctype html><script>window.__context__ = ${JSON.stringify({ ...PAGE, context: { csrftoken: "csrf-1", action: "/login/security-key", ...context } })}</script>`;

/** What the page asks a security key for: one of the account's `keys`. */
export const asking = (rpId: string, keys: ReadonlyArray<string>) => ({
  publicKeyCredentialRequestOptions: {
    challenge: CHALLENGE,
    rpId,
    timeout: 60000,
    userVerification: "preferred",
    allowCredentials: keys.map((id) => ({ type: "public-key", id })),
  },
});

export const html = (text: string): Response => new Response(text, { headers: { "content-type": "text/html" } });

/** The parts of npm's form a test reads. A user handle is always null. */
export const Form = Schema.Struct({
  webAuthnAssertion: Schema.Struct({
    id: Schema.String,
    rawId: Schema.String,
    response: Schema.Struct({
      authenticatorData: Schema.String,
      clientDataJSON: Schema.String,
      signature: Schema.String,
      userHandle: Schema.OptionFromNullOr(Schema.String),
    }),
  }),
});

export const bytesOf = (base64Url: string): Uint8Array<ArrayBuffer> => Uint8Array.from(Option.getOrThrow(Option.getSuccess(Base64Url.decode(base64Url))));

const Init = Schema.Struct({
  method: Schema.OptionFromOptionalKey(Schema.String),
  headers: Schema.Record(Schema.String, Schema.String),
  body: Schema.OptionFromOptionalKey(Schema.String),
});

/** A `fetch` that is npm's site: it answers a read with `page`, and a form it is posted with `posted`. */
export const npmSite = (page: () => Response, posted: (form: Request) => Response): typeof fetch =>
  Object.assign(async (_url: unknown, init: unknown) => {
    const { method, headers, body } = Schema.decodeUnknownSync(Init)(init);
    return Option.contains(method, "POST")
      ? posted(new Request(`https://${NPM_RP_ID}`, { method: "POST", headers, body: Option.getOrElse(body, () => "") }))
      : page();
  }, globalThis.fetch);

/**
 * Routes `https://www.npmjs.com` requests to a loopback test server (`targetOrigin`) while `run` executes,
 * keeping every other off-machine host blocked by `this-machine-only.ts`.
 */
export async function withNpmSite<A>(targetOrigin: string, run: () => Promise<A>): Promise<A> {
  const prior = globalThis.fetch;
  globalThis.fetch = Object.assign(async (...[input, ...init]: Parameters<typeof fetch>) => {
    const url = new URL(input instanceof Request ? input.url : input);
    if (url.origin === `https://${NPM_RP_ID}`) {
      const target = new URL(`${url.pathname}${url.search}`, targetOrigin);
      return await prior(input instanceof Request ? new Request(target, input) : target, ...init);
    }
    return await prior(input, ...init);
  }, prior);
  try {
    return await run();
  } finally {
    globalThis.fetch = prior;
  }
}

const ClientData = Schema.fromJsonString(
  Schema.Struct({
    type: Schema.Literal("webauthn.get"),
    origin: Schema.Literal(`https://${NPM_RP_ID}`),
    crossOrigin: Schema.Literal(false),
  }),
);

/** A P-256 passkey made for the test, as the organization's server holds it. */
export async function makePasskey(credentialId: string) {
  const { privateKey, publicKey } = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  const publicKeySpki = Buffer.from(await crypto.subtle.exportKey("spki", publicKey)).toString("base64");
  const key = `-----BEGIN PUBLIC KEY-----\n${publicKeySpki}\n-----END PUBLIC KEY-----\n`;
  const asked: Array<{ readonly key: string; readonly rpId: string; readonly maybeCredentialId: Option.Option<string>; readonly byteLength: number }> = [];
  const sign = async (bytes: Uint8Array<ArrayBuffer>) => new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, privateKey, bytes));
  const verifies = (bytes: Uint8Array, signature: Uint8Array) => verify("sha256", bytes, { key, dsaEncoding: "der" }, signature);
  /** `isRegistered` is false once the organization has no passkey for npm. `maybeRawSignature` overrides returned signature bytes for fault tests. */
  const server = { isRegistered: true, maybeRawSignature: Option.none<Uint8Array<ArrayBuffer>>() };
  return {
    credentialId,
    server,
    /** What the connector asked the server to sign. */
    asked,
    sign,
    /** Whether a DER signature is this key's over the bytes, as Node reads one. */
    verifies,
    /** Whether the form npm's page posts holds this key's answer for https://www.npmjs.com. */
    answers: async (form: string): Promise<boolean> => {
      const { id, response } = bodyOf(Form, form).webAuthnAssertion;
      const clientData = bytesOf(response.clientDataJSON);
      const authenticatorData = bytesOf(response.authenticatorData);
      const rpIdHash = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(NPM_RP_ID)));
      const clientHash = new Uint8Array(await crypto.subtle.digest("SHA-256", clientData));
      const hasRpIdHash = authenticatorData.byteLength === 37 && Buffer.from(authenticatorData.subarray(0, 32)).equals(rpIdHash);
      const hasClientData = Option.isSome(Schema.decodeUnknownOption(ClientData)(new TextDecoder().decode(clientData)));
      return id === credentialId && hasRpIdHash && hasClientData && verifies(Buffer.concat([authenticatorData, clientHash]), bytesOf(response.signature));
    },
    /** The functions of the organization's server, as a module of the test's Convex named `keys`. */
    functions: {
      sign: actionGeneric({
        args: { key: v.string(), rpId: v.string(), credentialId: v.optional(v.string()), signedBytes: v.bytes() },
        returns: v.object({ credentialId: v.string(), publicKeySpki: v.string(), signature: v.bytes() }),
        handler: async (_ctx, args) => {
          asked.push({ key: args.key, rpId: args.rpId, maybeCredentialId: Option.fromUndefinedOr(args.credentialId), byteLength: args.signedBytes.byteLength });
          if (!server.isRegistered || args.rpId !== NPM_RP_ID) throw new Error("No passkey credential matches that relying party for this organization.");
          const signature = Option.isSome(server.maybeRawSignature)
            ? server.maybeRawSignature.value.buffer
            : (await sign(new Uint8Array(args.signedBytes))).buffer;
          return { credentialId, publicKeySpki, signature };
        },
      }),
      handle: actionGeneric({ args: {}, handler: async () => await createFunctionHandle(makeFunctionReference<"action">("keys:sign")) }),
    },
  };
}
export type Passkey = Awaited<ReturnType<typeof makePasskey>>;

/** npm's web approval of guarded writes, whose pages the passkey can answer: one page and one one-time result per write. */
export class Approvals {
  private readonly approved = new Set<string>();
  private asked = 0;

  constructor(private readonly passkey: Passkey) {}

  /** Whether a write carries the result of a page the passkey answered. */
  admits(maybeOtp: Option.Option<string>): boolean {
    return Option.exists(maybeOtp, (otp) => this.approved.has(otp.replace(/^otp-/, "")));
  }

  /** npm's refusal of a write until its page is approved. */
  challenge(origin: string): Response {
    this.asked += 1;
    return json({ authUrl: `https://${NPM_RP_ID}/auth/cli/auth-${this.asked}`, doneUrl: `${origin}/-/v1/done?authId=auth-${this.asked}` }, 401);
  }

  /** npm's page, its form's address and the address that says how it went, or none for any other request. */
  async answer(method: string, { pathname, searchParams }: URL, body: string): Promise<Option.Option<Response>> {
    const maybePage = between(pathname, "/auth/cli/", "");
    if (method === "GET" && Option.isSome(maybePage)) {
      return Option.some(
        html(
          pageWith({ ...asking(NPM_RP_ID, [this.passkey.credentialId]), action: `/login/security-key/${maybePage.value}`, isNewPublishAuthEscalation: true }),
        ),
      );
    }
    const maybeForm = between(pathname, "/login/security-key/", "");
    if (method === "POST" && Option.isSome(maybeForm)) {
      if (!(await this.passkey.answers(body))) return Option.some(new Response("bad signature", { status: 401 }));
      this.approved.add(maybeForm.value);
      return Option.some(json({ ok: true }));
    }
    if (pathname !== "/-/v1/done") return Option.none();
    return Option.some(
      pipe(
        Option.filter(Option.fromNullOr(searchParams.get("authId")), (id) => this.approved.has(id)),
        Option.match({ onNone: () => empty(202), onSome: (id) => json({ token: `otp-${id}` }) }),
      ),
    );
  }
}
