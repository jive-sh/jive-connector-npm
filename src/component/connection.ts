import { connector } from "./connector";

export const {
  status,
  forOrganization,
  types,
  schema,
  options,
  setupSteps,
  forget,
  allow,
  issue,
  sealedOf,
  exportSealed,
  beginRefresh,
  reseal,
  releaseRefresh,
  expireSignIn,
  recordSetupStep,
  configurePasskeySigner,
  passkeySignerOf,
} = connector.connection;
export const completeSetupStep: typeof connector.connection.completeSetupStep = connector.connection.completeSetupStep;
export const startSetupStep: typeof connector.connection.startSetupStep = connector.connection.startSetupStep;
export const pollSetupStep: typeof connector.connection.pollSetupStep = connector.connection.pollSetupStep;
export const store: typeof connector.connection.store = connector.connection.store;
export const ofOrganization: typeof connector.connection.ofOrganization = connector.connection.ofOrganization;
export const connect: typeof connector.connection.connect = connector.connection.connect;
export const request: typeof connector.connection.request = connector.connection.request;
export const importSealed: typeof connector.connection.importSealed = connector.connection.importSealed;
export const disconnect: typeof connector.connection.disconnect = connector.connection.disconnect;
export const authorized: typeof connector.connection.authorized = connector.connection.authorized;
