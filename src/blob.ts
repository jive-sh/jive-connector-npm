/**
 * What an npm connection's credential holds, as the string connect code or the server hands `connection.connect`:
 * the account's npm token, and whether Jive may end it at npm. Pure, so the installing app uses the same definition.
 */
export interface NpmBlob {
  readonly token: string;
  /** False for a token the organization's other pipelines also use: ending it would break them. */
  readonly endable: boolean;
  /** When the session ends, for a token from npm's browser login: such a token is a session of the whole account. */
  readonly sessionExpiresAt?: number;
  /** The organization's keychain reference for www.npmjs.com. Never a private key. */
  readonly passkeyId?: string;
}

export const npmBlob = (input: NpmBlob): string => JSON.stringify({
  token: input.token,
  endable: input.endable,
  ...(input.sessionExpiresAt === undefined ? {} : { sessionExpiresAt: input.sessionExpiresAt }),
  ...(input.passkeyId === undefined ? {} : { passkeyId: input.passkeyId }),
});

/** The blob, or throws: the component stores only what `npmBlob` made. A blob with no `endable` is never ended. */
export const parseNpmBlob = (blob: string): NpmBlob => {
  const parsed: { readonly token: string; readonly endable?: boolean; readonly sessionExpiresAt?: number; readonly passkeyId?: string } = JSON.parse(blob);
  const expiry = parsed.sessionExpiresAt;
  const passkeyId = parsed.passkeyId;
  return { token: parsed.token, endable: parsed.endable === true,
    ...(expiry !== undefined && Number.isSafeInteger(expiry) && expiry > 0 ? { sessionExpiresAt: expiry } : {}),
    ...(typeof passkeyId === "string" && passkeyId.length > 0 && passkeyId.length <= 200 ? { passkeyId } : {}),
  };
};
