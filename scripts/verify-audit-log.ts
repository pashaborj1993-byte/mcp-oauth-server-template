/** Usage: npm run audit:verify -- <file>   (uses AUDIT_HMAC_KEY from the environment if set) */
import { readFileSync } from 'node:fs';
import { verifyAuditChain } from '../src/audit/audit.js';

const file = process.argv[2] ?? process.env.AUDIT_LOG_FILE;
if (!file) {
  console.error('Usage: npm run audit:verify -- <file>');
  process.exit(1);
}
const res = verifyAuditChain(readFileSync(file, 'utf8'), process.env.AUDIT_HMAC_KEY || undefined);
if (res.ok) {
  console.log(`OK: ${res.records} records, hash chain intact.`);
} else {
  console.error(`TAMPERED: line ${res.brokenAt}: ${res.reason} (${res.records} records)`);
  process.exit(2);
}
