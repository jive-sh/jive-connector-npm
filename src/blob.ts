/**
 * What an npm connection's credential holds, as the string connect code or the server hands `connection.connect`:
 * the account's npm token, and whether Jive may end it at npm. Pure, so the installing app uses the same definition.
 */
export interface NpmBlob {
  readonly token: string;
  /** False for a token the organization's other pipelines also use: ending it would break them. */
  readonly endable: boolean;
}

export const npmBlob = (input: NpmBlob): string => JSON.stringify({ token: input.token, endable: input.endable });

/** The blob, or throws: the component stores only what `npmBlob` made. A blob with no `endable` is never ended. */
export const parseNpmBlob = (blob: string): NpmBlob => {
  const parsed: { readonly token: string; readonly endable?: boolean } = JSON.parse(blob);
  return { token: parsed.token, endable: parsed.endable === true };
};
