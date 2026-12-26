import { Option, Record, Schema, Struct } from "effect";

/** Runs with these environment variables, then puts back what they were. */
export async function withEnvironment<A>(values: Readonly<Record<string, string>>, run: () => Promise<A>): Promise<A> {
  const before = Struct.pick(Record.getSomes(Record.map(process.env, Option.fromUndefinedOr)), Object.keys(values));
  Object.assign(process.env, values);
  try {
    return await run();
  } finally {
    for (const name of Object.keys(values)) delete process.env[name];
    Object.assign(process.env, before);
  }
}

/** The key connections are sealed under, made of one byte. */
export const connectionKey = (byte: number): string => `1:${Buffer.alloc(32, byte).toString("base64")}`;

/** A stored connection's end, for one that has none: null. */
export const NO_END = Schema.encodeSync(Schema.Struct({ expiresAt: Schema.OptionFromNullOr(Schema.Number) }))({ expiresAt: Option.none() });
