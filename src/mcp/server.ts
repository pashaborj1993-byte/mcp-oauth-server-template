import { createHash } from 'node:crypto';
import { McpServer, requireScopes, type AuthInfo, type CallToolResult } from '@modelcontextprotocol/server';
import { z } from 'zod';
import type { AuditSink } from '../audit/audit.js';
import { SCOPES } from '../auth/scopes.js';
import { NotesRepository } from './notes.js';

export interface McpDeps {
  name: string;
  version: string;
  audit: AuditSink;
  notes: NotesRepository;
}

/**
 * Builds the MCP server for one request. The SDK calls this factory per HTTP
 * request with the verified AuthInfo, so every tool runs with the caller's
 * identity in scope and nothing leaks between users.
 *
 * Replace the example "notes" tools with your own. The pattern to keep:
 *  - `scopeChallenge: requireScopes(...)` on every tool that needs more than the
 *    base scope. The SDK answers HTTP 403 with
 *    `WWW-Authenticate: Bearer error="insufficient_scope", scope="..."` so
 *    clients can step up, as the MCP spec describes.
 *  - `audited(...)` around every handler so each call lands in the audit log.
 *  - All four tool annotations (readOnlyHint, destructiveHint, idempotentHint,
 *    openWorldHint) set explicitly on every tool, so clients can ask the user
 *    before destructive calls. Some directories reject tools missing any of them.
 */
export function buildMcpServer(deps: McpDeps, authInfo: AuthInfo | undefined): McpServer {
  const server = new McpServer({ name: deps.name, version: deps.version });
  const subject = String(authInfo?.extra?.sub ?? 'anonymous');

  const audited = <A>(tool: string, fn: (args: A) => Promise<CallToolResult>) =>
    async (args: A): Promise<CallToolResult> => {
      const started = Date.now();
      let outcome: 'success' | 'failure' = 'success';
      let error: string | undefined;
      try {
        const res = await fn(args);
        if (res.isError) outcome = 'failure';
        return res;
      } catch (err) {
        outcome = 'failure';
        error = (err as Error).message;
        throw err;
      } finally {
        deps.audit.write({
          type: 'mcp.tool_call',
          outcome,
          tool,
          subject,
          clientId: authInfo?.clientId,
          scopes: authInfo?.extra?.grantedScopes,
          // Never log raw arguments: they may contain personal data. Keys + hash are enough to correlate.
          argKeys: args && typeof args === 'object' ? Object.keys(args) : [],
          argHash: createHash('sha256').update(JSON.stringify(args ?? null)).digest('hex').slice(0, 16),
          durationMs: Date.now() - started,
          ...(error ? { error } : {})
        });
      }
    };

  const text = (t: string): CallToolResult => ({ content: [{ type: 'text', text: t }] });

  server.registerTool(
    'whoami',
    {
      title: 'Who am I',
      description: 'Return the authenticated user, client and granted scopes.',
      annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false }
    },
    audited('whoami', async () => {
      const info = {
        subject,
        clientId: authInfo?.clientId,
        scopes: authInfo?.extra?.grantedScopes ?? [],
        effectiveScopes: authInfo?.scopes ?? [],
        expiresAt: authInfo?.expiresAt ? new Date(authInfo.expiresAt * 1000).toISOString() : undefined
      };
      return { content: [{ type: 'text', text: JSON.stringify(info, null, 2) }], structuredContent: info };
    })
  );

  server.registerTool(
    'list_notes',
    {
      title: 'List notes',
      description: "List the caller's notes, newest first.",
      inputSchema: z.object({ limit: z.number().int().min(1).max(100).default(20) }),
      annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
      scopeChallenge: requireScopes(SCOPES.NOTES_READ)
    },
    audited('list_notes', async ({ limit }: { limit: number }) => {
      const notes = deps.notes.list(subject, limit);
      if (notes.length === 0) return text('No notes yet.');
      return text(notes.map((n) => `- [${n.id}] ${n.text} (${n.createdAt})`).join('\n'));
    })
  );

  server.registerTool(
    'add_note',
    {
      title: 'Add note',
      description: 'Save a short note for the caller.',
      inputSchema: z.object({ text: z.string().min(1).max(2000) }),
      annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false },
      scopeChallenge: requireScopes(SCOPES.NOTES_WRITE)
    },
    audited('add_note', async ({ text: body }: { text: string }) => {
      const note = deps.notes.add(subject, body);
      return text(`Saved note ${note.id}.`);
    })
  );

  server.registerTool(
    'delete_all_notes',
    {
      title: 'Delete all notes',
      description: "Permanently delete all of the caller's notes. Requires the admin scope.",
      inputSchema: z.object({ confirm: z.literal(true).describe('Must be true') }),
      annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: true, openWorldHint: false },
      scopeChallenge: requireScopes(SCOPES.ADMIN)
    },
    audited('delete_all_notes', async () => {
      const n = deps.notes.clear(subject);
      return text(`Deleted ${n} note(s).`);
    })
  );

  return server;
}
