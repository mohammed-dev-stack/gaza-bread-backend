/**
 * @file errors.ts
 * @module GazaBread/Common/Errors
 * @description Centralized error definitions and HTTP status code mappings 
 * enforcing Contract v1 §D3 uniform error envelope standards.
 */

export interface ErrorDefinition {
  status: number;
  code: string;
  msgKey: string;
}

export const ERROR_REGISTRY: Record<string, ErrorDefinition> = {
  // Authentication & Security
  AUTH_REQUIRED: { status: 401, code: 'AUTH_REQUIRED', msgKey: 'err.auth_required' },
  AUTH_FORBIDDEN: { status: 403, code: 'AUTH_FORBIDDEN', msgKey: 'err.auth_forbidden' },
  DEVICE_REVOKED: { status: 403, code: 'DEVICE_REVOKED', msgKey: 'err.device_revoked' },

  // Payload & Request Syntax
  BAD_REQUEST: { status: 400, code: 'BAD_REQUEST', msgKey: 'err.bad_request' },
  PAYLOAD_TOO_LARGE: { status: 413, code: 'PAYLOAD_TOO_LARGE', msgKey: 'err.payload_too_large' },
  NOT_FOUND: { status: 404, code: 'NOT_FOUND', msgKey: 'err.not_found' },
  METHOD_NOT_ALLOWED: { status: 405, code: 'METHOD_NOT_ALLOWED', msgKey: 'err.method_not_allowed' },
  TOO_MANY_REQUESTS: { status: 429, code: 'TOO_MANY_REQUESTS', msgKey: 'err.too_many_requests' },

  // Domain & Plan Errors
  PLAN_INVALID: { status: 422, code: 'PLAN_INVALID', msgKey: 'err.plan_invalid' },
  PLAN_CONFLICT: { status: 409, code: 'PLAN_CONFLICT', msgKey: 'err.plan_conflict' },
  ENROLL_CODE_INVALID: { status: 400, code: 'ENROLL_CODE_INVALID', msgKey: 'err.enroll_code_invalid' },
  ENROLL_CODE_USED: { status: 409, code: 'ENROLL_CODE_USED', msgKey: 'err.enroll_code_used' },
  TICKET_NOT_FOUND: { status: 404, code: 'TICKET_NOT_FOUND', msgKey: 'err.ticket_not_found' },
  MANIFEST_NOT_FOUND: { status: 404, code: 'MANIFEST_NOT_FOUND', msgKey: 'err.manifest_not_found' },
  INCIDENT_STATE: { status: 409, code: 'INCIDENT_STATE', msgKey: 'err.incident_state' },

  // Fallback Internal Server Error
  INTERNAL: { status: 500, code: 'INTERNAL', msgKey: 'err.internal' },
};