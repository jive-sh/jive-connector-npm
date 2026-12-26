import { cpSync, readFileSync, rmSync } from "node:fs";
import { resolve } from "node:path";
import { Option, Record } from "effect";

/**
 * The example app with this connector installed from its source, on a local Convex backend. The test makes its own, so it
 * needs neither the build nor the app `jive-connector cicd audit` makes, which exists only after the tests have run.
 */

const ROOT = resolve(import.meta.dir, "..");
const APP = resolve(ROOT, "dist/registry-app");
const CONVEX = resolve(ROOT, "node_modules/convex/bin/main.js");

/** Runs the Convex CLI in the app, and only ever against its local backend: no `CONVEX_*` variable reaches it but this one. */
export async function convex(args: ReadonlyArray<string>) {
  const env = Object.fromEntries(
    Object.entries(Record.getSomes(Record.map(process.env, Option.fromUndefinedOr))).filter(([name]) => !name.startsWith("CONVEX_")),
  );
  // Async, never spawnSync: the fake registry is served by this process, which must keep answering meanwhile.
  const child = Bun.spawn(["node", CONVEX, ...args], { cwd: APP, env: { ...env, CONVEX_AGENT_MODE: "anonymous" }, stdout: "pipe", stderr: "pipe" });
  const [stdout, stderr, exitCode] = await Promise.all([new Response(child.stdout).text(), new Response(child.stderr).text(), child.exited]);
  return { exitCode, stdout, stderr };
}

async function mustRun(args: ReadonlyArray<string>) {
  const { exitCode, stdout, stderr } = await convex(args);
  if (exitCode !== 0) throw new Error(`convex ${args.join(" ")} exited with ${exitCode}:\n${stdout}\n${stderr}`);
}

/** Makes the app anew with these variables set, and pushes it. */
export async function pushRegistryApp(variables: Readonly<Record<string, string>>) {
  rmSync(APP, { recursive: true, force: true });
  const installed = resolve(APP, "node_modules/jive-connector-npm");
  // A copy, never a link: a push writes the component's generated code again, which would hide that the committed code is old.
  cpSync(resolve(ROOT, "src"), resolve(installed, "src"), { recursive: true });
  const exports = { "./convex.config.js": "./src/component/convex.config.ts" };
  await Bun.write(resolve(installed, "package.json"), JSON.stringify({ name: "jive-connector-npm", type: "module", exports }));
  cpSync(resolve(ROOT, "example/convex"), resolve(APP, "convex"), { recursive: true, filter: (path) => !path.endsWith("_generated") });
  await Bun.write(resolve(APP, "package.json"), JSON.stringify({ name: "registry-app", private: true, type: "module", dependencies: { convex: "*" } }));

  await mustRun(["init"]);
  // Checked before anything is written: these calls must never reach a deployment on Convex's servers.
  const local = readFileSync(resolve(APP, ".env.local"), "utf8");
  if (!/^CONVEX_DEPLOYMENT=anonymous:[\w-]+(?:[ \t]+#[^\r\n]*)?\r?$/m.test(local) || !/^CONVEX_URL=http:\/\/127\.0\.0\.1:\d+\/?\r?$/m.test(local)) {
    throw new Error("the registry test requires an anonymous loopback Convex deployment");
  }
  for (const [name, value] of Object.entries(variables)) await mustRun(["env", "set", name, value]);
  // The audit type-checks the example app. Here only its behavior matters.
  await mustRun(["dev", "--once", "--typecheck", "disable"]);
}
