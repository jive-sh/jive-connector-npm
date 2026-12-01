import { connector } from "./connector";

export const { create, get, list, update, remove } = connector.resourceType("organization");
