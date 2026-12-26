import { Option, Schema } from "effect";

/**
 * What an npm connection's credential holds, as the string connect code or the server hands `connection.connect`:
 * the account's npm token, and whether Jive may end it at npm. Pure, so the installing app uses the same definition.
 */
export interface NpmBlob {
  readonly token: string;
  /** False for a token the organization's other pipelines also use: ending it would break them. */
  readonly endable: boolean;
  /** When the session ends, for a token from npm's browser login: such a token is a session of the whole account. */
  readonly maybeSessionExpiresAt: Option.Option<number>;
  /** The organization's keychain reference for www.npmjs.com. Never a private key. */
  readonly maybePasskeyId: Option.Option<string>;
}

/** The sealed text. Organizations hold these bytes, so its keys and their order stay as they are, and a key without a value is left out. */
const encodeBlob = Schema.encodeSync(
  Schema.fromJsonString(
    Schema.Struct({
      token: Schema.String,
      endable: Schema.Boolean,
      sessionExpiresAt: Schema.OptionFromOptionalKey(Schema.Number),
      passkeyId: Schema.OptionFromOptionalKey(Schema.String),
    }),
  ),
);

export const npmBlob = ({ token, endable, maybeSessionExpiresAt, maybePasskeyId }: NpmBlob): string =>
  encodeBlob({ token, endable, sessionExpiresAt: maybeSessionExpiresAt, passkeyId: maybePasskeyId });

/** A blob as anyone may have written it: whatever isn't the token is read only when it is what `npmBlob` writes. */
const decodeBlob = Schema.decodeUnknownOption(
  Schema.fromJsonString(
    Schema.Struct({
      token: Schema.String,
      endable: Schema.OptionFromOptionalKey(Schema.Unknown),
      sessionExpiresAt: Schema.OptionFromOptionalKey(Schema.Unknown),
      passkeyId: Schema.OptionFromOptionalKey(Schema.Unknown),
    }),
  ),
);
const isEnd = (value: unknown): value is number => typeof value === "number" && Number.isSafeInteger(value) && value > 0;
const isPasskeyId = (value: unknown): value is string => typeof value === "string" && value.length > 0 && value.length <= 200;

/** The blob, or throws: the component stores only what `npmBlob` made. A blob with no `endable` is never ended. */
export const parseNpmBlob = (blob: string): NpmBlob => {
  // The error never quotes the blob, which holds the token.
  const { token, endable, sessionExpiresAt, passkeyId } = Option.getOrThrowWith(decodeBlob(blob), () => new Error("the npm credential can't be read"));
  return {
    token,
    endable: Option.contains(endable, true),
    maybeSessionExpiresAt: Option.filter(sessionExpiresAt, isEnd),
    maybePasskeyId: Option.filter(passkeyId, isPasskeyId),
  };
};
