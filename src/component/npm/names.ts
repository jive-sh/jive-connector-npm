import { Array as Arr, Option } from "effect";
import validateNpmPackageName from "validate-npm-package-name";

/**
 * Whether npm gives a package this name today. Checked before a name reaches a row or a URL: a package is bound to its
 * repository by name, and another spelling of a path (`@acme%2fsite`, `@acme/x/../@acme%2fsite`) or of a name
 * (`JSONStream` beside `jsonstream`) would pass that binding and the grant as a different package. npm's older names
 * with capitals are refused with them.
 */
export const isPackageName = (name: string): boolean => validateNpmPackageName(name).validForNewPackages;

/** An npm organization's name: what stands before the slash in its packages' names, without the `@`. */
export const isOrganizationName = (name: string): boolean => !name.startsWith(".") && isPackageName(`@${name}/package`);

/** The owner and name of a GitHub repository written `owner/name`, or none for any other text. */
export function repositoryNameOf(repository: string): Option.Option<{ readonly owner: string; readonly name: string }> {
  const parts = repository.split("/");
  return Option.filter(
    Option.all({ owner: Arr.get(parts, 0), name: Arr.get(parts, 1) }),
    ({ owner, name }) => parts.length === 2 && owner !== "" && name !== "",
  );
}
