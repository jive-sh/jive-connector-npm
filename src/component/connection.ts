import { connector } from "./connector";

export const { store, status, ofOrganization, forOrganization, types, forget, allow, issue, sealedOf, beginRefresh, reseal, releaseRefresh } = connector.connection;
export const connect: typeof connector.connection.connect = connector.connection.connect;
export const disconnect: typeof connector.connection.disconnect = connector.connection.disconnect;
export const authorized: typeof connector.connection.authorized = connector.connection.authorized;
