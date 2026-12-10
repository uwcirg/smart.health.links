// Interface for creating or updating an SHL
// aside from userId, represents the user-defined SHL fields
export interface HealthLinkConfig {
  passcode?: string;
  exp?: number;
  label?: string;
}

// Internal SHL representation including internal access criteria
export interface HealthLink {
  config: HealthLinkConfig;
  active: boolean;
  id: string;
  managementToken: string;
}

// Public SHL content exposed via "/shlink:" url
export interface SHLDecoded {
  id: string;
  url: string;
  flag: string;
  key: string & { length: 43 };
  exp?: number;
  label?: string;
  v?: number;
}

// File properties (no content)
export interface FileSummary {
  label?: string;
  added: string;
  contentType: string;
  contentHash: string;
}

// Which access log entries to return: owner's own views, everyone else's, or both
export const ACCESS_LOG_VIEWER_FILTERS = ['self', 'other', 'all'] as const;
export type AccessLogViewerFilter = typeof ACCESS_LOG_VIEWER_FILTERS[number];

// Entry in an SHL's access history
export interface AccessLogEntry {
  recipient: string;
  accessTime: string;
  ipAddress?: string;
  isOwner: boolean;
}

export interface EventLogEntry {
  eventType: ShlinkEventType;
  time: string;
  detail: string | undefined;
}

// Which sources the combined activity feed draws from: access log entries, lifecycle events, or both (when unset)
export const ACTIVITY_KINDS = ['access', 'event'] as const;
export type ActivityKind = typeof ACTIVITY_KINDS[number];

export interface ActivityQuery {
  shlId?: string;
  kind?: ActivityKind;
  includeOwnViews: boolean;
  limit: number;
}

// Entry in a user's combined activity feed, merging access log entries and lifecycle events across their SHLs
export type ActivityEntry =
  | {
    kind: 'access';
    shlId: string;
    time: string;
    recipient: string;
    ipAddress?: string;
    isOwner: boolean;
  }
  | {
    kind: 'event';
    shlId: string;
    time: string;
    eventType: ShlinkEventType;
    detail?: string;
  };

// All data relating to an SHL, including public fields, internal access criteria, and files
export interface HealthLinkFull extends SHLDecoded, HealthLink {
  files: FileSummary[];
}

// HealthLinkFull without config, and with passcode
export interface HealthLinkFullFlat extends Omit<HealthLinkFull, 'config'>, Pick<HealthLinkConfig, 'passcode'> {
  shlink?: string;
}

// Entry in SHL manifest, can be file or endpoint
export interface SHLinkManifestEntry {
  contentType: 'application/fhir+json' | 'application/smart-health-card' | 'application/smart-api-access';
  embedded?: string;
  location: string;
}

// HealthLink file interface (add and retrieve for manifest)
export interface HealthLinkFileContent {
  contentType: string;
  hash?: string;
  content: Uint8Array;
}

// HealthLink endpoint interface (add and retrieve for manifest)
export interface HealthLinkEndpointContent {
  id?: string;
  refreshTime?: string;
  endpointUrl: string;
  config: {
    key: string;
    clientId: string;
    clientSecret: string;
    tokenEndpoint: string;
    refreshToken: string;
  };
  accessTokenResponse?: {
    access_token: string;
    scope: string;
    refresh_token?: string;
  };
}

// SHL Manifest
export interface SHLinkManifest {
  files: SHLinkManifestEntry[];
}

// Input type for retrieving SHL manifest
export interface HealthLinkManifestRequest {
  recipient: string;
  passcode?: string;
  embeddedLengthMax?: number;
}

/** Database table result types */
/** [key: string]: unknown --> satisfies sqlite RowObject constraint for <T> in db.queryEntries<T>() calls */
export interface cas_item {
  [key: string]: unknown;
  content_hash: string;
  content: Uint8Array;
  content_type: string;
}
export interface user {
  [key: string]: unknown;
  id?: string;
  sub?: string;
}
export interface user_shlink {
  [key: string]: unknown;
  user?: string;
  shlink?: string;
}
export interface shlink_access {
  [key: string]: unknown;
  id?: string;
  active?: number;
  config_exp?: number;
  config_passcode?: string;
  management_token?: string;
}
export interface shlink_public {
  [key: string]: unknown;
  shlink?: string;
  manifest_url?: string;
  flag?: string;
  encryption_key?: string & { length: 43 };
  label?: string;
  version?: number;
}
export interface shlink_file {
  [key: string]: unknown;
  shlink?: string;
  label?: string;
  added_time?: string;
  content_type?: string;
  content_hash: string;
}
export interface shlink_endpoint {
  [key: string]: unknown;
  id?: string;
  shlink?: string;
  added_time?: string;
  endpoint_url?: string;
  config_key?: string;
  config_client_id?: string;
  config_client_secret?: string;
  config_token_endpoint?: string;
  config_refresh_token?: string;
  refresh_time?: string;
  access_token_response?: string;
}
export interface shlink_access_log {
  [key: string]: unknown;
  shlink?: string;
  recipient?: string;
  access_time?: string;
  ip_address?: string;
  is_owner?: number;
}

export type ShlinkEventType =
  | 'created'
  | 'updated_passcode'
  | 'updated_expiration'
  | 'updated_label'
  | 'expired'
  | 'deactivated'
  | 'reactivated'
  | 'file_added'
  | 'file_deleted'
  | 'file_updated'
  | 'endpoint_added'
  | 'endpoint_deleted'
  | 'endpoint_updated';

export interface shlink_event {
  [key: string]: unknown;
  shlink?: string;
  event_type?: ShlinkEventType;
  event_time?: string;
  detail?: string;
}

// Single entry returned to clients for an SHL's event history
export interface ShlinkEventSummary {
  eventType: ShlinkEventType;
  time: string;
  detail?: string;
}

type Action = 'create' | 'read' | 'update' | 'delete' | 'execute' | 'login' | 'logout';
type Severity = 'critical' | 'error' | 'warning' | 'info' | 'debug';

export interface LogMessage {
  version: string;
  severity: Severity;
  action: Action;
  occurred?: string; // datetime of event
  request_id?: string; // correlates all log entries for a single request
  subject?: string; // subject id
  agent?: {
    ip_address?: string;
    user_agent?: string | null;
    type?: string; // e.g. system, user
    who?: string; // agent id
  };
  source?: {
    observer?: string; // system url
    type?: string; // system/project name
    version?: string; // system version
  }
  entity?: {
    detail?: {[key: string] : string}; // additional info
    query?: string; // query parameters
  };
  outcome?: string; // failure or warning details
}

export interface LogMessageSimple extends Partial<LogMessage> {
  action: Action;
}
