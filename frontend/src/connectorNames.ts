import names from "./names.json";
import type { ConnectorType } from "./types";

/** What each kind of source is called, on every screen. */
export const CONNECTOR_NAMES: Record<ConnectorType, string> = names.connectors;
