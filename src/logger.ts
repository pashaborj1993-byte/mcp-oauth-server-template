import { pino, type Logger } from 'pino';

/** Paths that must never reach a log line. */
export const REDACT_PATHS = [
  'token',
  'access_token',
  'refresh_token',
  'code',
  'code_verifier',
  'password',
  'client_secret',
  'authorization',
  '*.token',
  '*.access_token',
  '*.refresh_token',
  '*.code_verifier',
  '*.password',
  '*.client_secret',
  'req.headers.authorization',
  'req.headers.cookie'
];

export function createLogger(level: string): Logger {
  return pino({
    level,
    base: { svc: 'mcp-server' },
    redact: { paths: REDACT_PATHS, censor: '[REDACTED]' },
    timestamp: pino.stdTimeFunctions.isoTime
  });
}
