/** Every test's `fetch` reaches this machine alone, so a test that forgets its fake fails instead of asking npm or GitHub. */
const sending = globalThis.fetch;

globalThis.fetch = Object.assign(async (...[input, ...init]: Parameters<typeof fetch>) => {
  const { hostname, origin } = new URL(input instanceof Request ? input.url : input);
  if (hostname !== "127.0.0.1") throw new Error(`a test asked ${origin}, which isn't this machine`);
  return await sending(input, ...init);
}, sending);
