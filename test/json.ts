import { Array as Arr, Option, Predicate, Record, Schema } from "effect";

/** What the fakes send and read. An API sends null for what isn't there, which these write from an Option. */

const encodeNullable = Schema.encodeSync(Schema.OptionFromNullOr(Schema.Unknown));

/** `value` as an API sends it: each Option in it as its value, or null for none. */
export const asSent = (value: unknown): unknown => {
  if (Option.isOption(value)) return encodeNullable(Option.map(value, asSent));
  if (Array.isArray(value)) return value.map(asSent);
  return Predicate.isObject(value) ? Record.map(value, asSent) : value;
};

export const json = (value: unknown, status = 200): Response => Response.json(asSent(value), { status });

/** An answer without a body. */
export const empty = (status: number, headers: Readonly<Record<string, string>> = {}): Response =>
  new Response(new ReadableStream({ start: (stream) => stream.close() }), { status, headers });

/** A request's JSON body in the shape its endpoint takes, or a failure that names what is wrong with it. */
export const bodyOf = <S extends Schema.ConstraintDecoder<unknown>>(schema: S, text: string): S["Type"] =>
  Schema.decodeUnknownSync(Schema.fromJsonString(schema))(text);

/** The part of `text` between `before` and `after`, or none when it isn't written so. */
export const between = (text: string, before: string, after: string): Option.Option<string> =>
  text.length >= before.length + after.length && text.startsWith(before) && text.endsWith(after)
    ? Option.some(text.slice(before.length, text.length - after.length))
    : Option.none();

/** The segments of a path, each unescaped, to route a request by. */
export const segmentsOf = (path: string): ReadonlyArray<string> =>
  path
    .split("/")
    .filter((segment) => segment !== "")
    .map(decodeURIComponent);
/** The segment of a path already known to be that long. */
export const at = (segments: ReadonlyArray<string>, index: number): string => Option.getOrThrow(Arr.get(segments, index));

/** The value of a header a request or an answer has, or none. */
export const headerOf = ({ headers }: Request | Response, name: string): Option.Option<string> => Option.fromNullOr(headers.get(name));
/** The token a request acts with, or none. */
export const bearerOf = (request: Request): Option.Option<string> => Option.map(headerOf(request, "authorization"), (value) => value.replace("Bearer ", ""));
