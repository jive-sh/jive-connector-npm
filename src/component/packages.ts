import { connector } from "./connector";

export const { create, get, list, update, remove, resolve, setup } = connector.resourceType("package");
