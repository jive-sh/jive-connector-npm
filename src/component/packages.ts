import { connector } from "./connector";

export const { create, get, list, update, remove, setup } = connector.resourceType("package");
