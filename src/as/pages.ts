import type { PendingAuthorization, RegisteredClient } from '../store/authStore.js';

const SCOPE_TEXT: Record<string, string> = {
  'notes:read': 'Read your notes',
  'notes:write': 'Create and change your notes',
  admin: 'Administer this server (destructive actions)'
};

export function esc(s: unknown): string {
  return String(s ?? '').replace(/[&<>"']/g, (ch) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[ch]!);
}

const STYLE = `
  :root { color-scheme: light dark; --fg:#1b1b1f; --muted:#5f6068; --bg:#f6f6f8; --card:#fff; --line:#dcdce2; --accent:#3d5afe; --warn:#a15c00; --err:#b3261e; }
  @media (prefers-color-scheme: dark) { :root { --fg:#ececf1; --muted:#a3a3ad; --bg:#121216; --card:#1c1c22; --line:#33333c; --accent:#8c9eff; --warn:#ffb74d; --err:#f2b8b5; } }
  * { box-sizing: border-box; }
  body { margin:0; font: 15px/1.5 system-ui, -apple-system, "Segoe UI", sans-serif; background:var(--bg); color:var(--fg); display:grid; place-items:center; min-height:100vh; padding:24px; }
  main { width:100%; max-width:420px; background:var(--card); border:1px solid var(--line); border-radius:14px; padding:28px; }
  h1 { font-size:20px; margin:0 0 4px; }
  p { margin:8px 0; }
  .muted { color:var(--muted); font-size:13px; }
  .warn { color:var(--warn); font-size:13px; }
  .err { color:var(--err); font-weight:600; }
  ul { padding-left:20px; margin:8px 0 16px; }
  label { display:block; font-size:13px; margin:12px 0 4px; color:var(--muted); }
  input { width:100%; padding:10px 12px; border:1px solid var(--line); border-radius:8px; background:transparent; color:inherit; font:inherit; }
  .row { display:flex; gap:10px; margin-top:20px; }
  button { flex:1; padding:10px 14px; border-radius:8px; font:inherit; font-weight:600; cursor:pointer; border:1px solid var(--line); background:transparent; color:inherit; }
  button.primary { background:var(--accent); border-color:var(--accent); color:#fff; }
  code { font-size:12px; word-break:break-all; }
`;

function layout(title: string, body: string): string {
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex"><title>${esc(title)}</title><style>${STYLE}</style></head><body><main>${body}</main></body></html>`;
}

export function consentPage(o: { client: RegisteredClient; pending: PendingAuthorization; action: string; error?: string }): string {
  const { client, pending } = o;
  const redirectHost = (() => {
    try {
      return new URL(pending.redirectUri).host || pending.redirectUri;
    } catch {
      return pending.redirectUri;
    }
  })();
  const name = client.client_name ?? 'An application';
  let identity: string;
  if (client.registration === 'metadata_document') {
    identity = `<p class="muted">Verified by its domain: <code>${esc(new URL(client.client_id).host)}</code></p>`;
  } else if (client.registration === 'dynamic') {
    identity = `<p class="warn">This application registered itself and its name is not verified. Only continue if you started this sign-in.</p>`;
  } else {
    identity = `<p class="muted">Pre-registered application</p>`;
  }
  const scopes = pending.scopes.map((s) => `<li>${esc(SCOPE_TEXT[s] ?? s)} <span class="muted">(${esc(s)})</span></li>`).join('');
  return layout(
    'Authorize access',
    `<h1>${esc(name)} wants to access your account</h1>
     ${identity}
     <p class="muted">You will be sent back to <code>${esc(redirectHost)}</code></p>
     <p>It is asking to:</p>
     <ul>${scopes}</ul>
     ${o.error ? `<p class="err" role="alert">${esc(o.error)}</p>` : ''}
     <form method="post" action="${esc(o.action)}">
       <input type="hidden" name="request_id" value="${esc(pending.id)}">
       <label for="u">Username</label>
       <input id="u" name="username" autocomplete="username" required autofocus>
       <label for="p">Password</label>
       <input id="p" name="password" type="password" autocomplete="current-password" required>
       <div class="row">
         <button type="submit" name="action" value="deny" formnovalidate>Deny</button>
         <button type="submit" name="action" value="approve" class="primary">Sign in and allow</button>
       </div>
     </form>`
  );
}

export function errorPage(title: string, message: string): string {
  return layout(title, `<h1>${esc(title)}</h1><p>${esc(message)}</p>`);
}
