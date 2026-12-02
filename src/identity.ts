/** The server opens npm's browser login and polls the registry from this component. */
export const npmIdentity = {
  system: "npm",
  name: "npm",
  connectHosts: [],
  connect: { inputs: [], steps: [{ kind: "device-code" }, { kind: "done" }] },
} as const;
