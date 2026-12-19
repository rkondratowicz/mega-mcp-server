export function renderPlanHtml(baseUrl) {
  const esc = (s) =>
    String(s)
      .replaceAll("&", "&amp;")
      .replaceAll("<", "&lt;")
      .replaceAll(">", "&gt;")
      .replaceAll('"', "&quot;");
  const mcpUrl = `${baseUrl}/mcp`;
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>MEGA MCP Server — Plan &amp; Documentation</title>
  <style>
    body { font-family: system-ui, -apple-system, sans-serif; max-width: 780px; margin: 2rem auto; padding: 0 1.25rem; line-height: 1.6; color: #1a1a1a; }
    h1, h2, h3 { line-height: 1.25; }
    code { background: #f3f4f6; padding: 0.15rem 0.35rem; border-radius: 4px; font-size: 0.92em; }
    pre { background: #f3f4f6; padding: 1rem; border-radius: 6px; overflow-x: auto; }
    .card { border: 1px solid #e5e7eb; border-radius: 8px; padding: 1rem 1.25rem; margin: 1rem 0; }
    table { width: 100%; border-collapse: collapse; margin: 1rem 0; }
    th, td { text-align: left; border-bottom: 1px solid #e5e7eb; padding: 0.5rem 0.6rem; vertical-align: top; }
  </style>
</head>
<body>
  <h1>MEGA MCP Server — Plan &amp; Documentation</h1>
  <p>This remote Model Context Protocol (MCP) server exposes four tools over Streamable HTTP at <code>${esc(mcpUrl)}</code>. It supports MCP protocol revision <code>2026-07-28</code> (stateless, per-request metadata) and keeps backward compatibility with <code>2025-11-25</code>.</p>

  <h2>1. What the Tools Do</h2>
  <p>Every tool declares both an <code>inputSchema</code> and an <code>outputSchema</code>, and returns structured JSON in <code>structuredContent</code> (plus a JSON text block for backward compatibility).</p>
  <table>
    <thead>
      <tr><th>Tool</th><th>Purpose</th><th>Input</th><th>Structured Output</th></tr>
    </thead>
    <tbody>
      <tr>
        <td><code>memo_write</code></td>
        <td>Saves a plain-text note on the server.</td>
        <td><code>{ text: string }</code></td>
        <td><code>{ id: string }</code></td>
      </tr>
      <tr>
        <td><code>memo_search</code></td>
        <td>Searches saved notes by case-insensitive substring or tokens (newest first).</td>
        <td><code>{ query: string }</code></td>
        <td><code>{ notes: [{ id, text, createdAt }] }</code></td>
      </tr>
      <tr>
        <td><code>upload</code></td>
        <td>Stores a UTF-8 or base64-encoded file on this server and returns a public URL anyone can open.</td>
        <td><code>{ filename, content, encoding?, contentType? }</code></td>
        <td><code>{ url: string }</code></td>
      </tr>
      <tr>
        <td><code>transcribe</code></td>
        <td>Downloads audio from an HTTP(S) URL, converts it with ffmpeg, and transcribes it locally with whisper.cpp into timestamped segments.</td>
        <td><code>{ url: string }</code></td>
        <td><code>{ segments: [{ start, end, text }] }</code> (times in seconds)</td>
      </tr>
    </tbody>
  </table>

  <h2>2. How Sign-In &amp; Authorization Work</h2>
  <div class="card">
    <p>Only clients explicitly approved by the server owner can call <code>/mcp</code>. The server implements OAuth 2.1 as both an Authorization Server and a Protected Resource Server:</p>
    <ul>
      <li><strong>Discovery:</strong> Unauthenticated requests to <code>/mcp</code> return <code>401 Unauthorized</code> with a <code>WWW-Authenticate</code> header pointing to <code>/.well-known/oauth-protected-resource</code> (RFC 9728). Authorization server metadata is served at <code>/.well-known/oauth-authorization-server</code> (RFC 8414).</li>
      <li><strong>Client Registration:</strong> Supports both OAuth Client ID Metadata Documents (CIMD, HTTPS URL client IDs) and Dynamic Client Registration (RFC 7591 at <code>/oauth/register</code>).</li>
      <li><strong>Owner Consent:</strong> Clients redirect the owner's browser to <code>/oauth/authorize</code> with PKCE (<code>S256</code>) and the target <code>resource</code> indicator (RFC 8707). The owner authenticates with the server passcode and explicitly approves or denies the client.</li>
      <li><strong>Tokens:</strong> Authorization responses include <code>iss</code> (RFC 9207). Access tokens are audience-bound to <code>${esc(mcpUrl)}</code>, sent only in the <code>Authorization: Bearer</code> header, and expire after 24 hours.</li>
    </ul>
  </div>

  <h2>3. What Data This Server Keeps</h2>
  <div class="card">
    <ul>
      <li><strong>Notes (<code>memo_write</code> / <code>memo_search</code>):</strong> Stored as JSON on the server disk so authorized clients can search them across requests.</li>
      <li><strong>Uploaded files (<code>upload</code>):</strong> Stored on disk under random unguessable IDs and served publicly at <code>/files/&lt;id&gt;/&lt;filename&gt;</code> without authentication, up to 10 MB per file.</li>
      <li><strong>Audio for transcription (<code>transcribe</code>):</strong> Downloaded to a temporary directory, transcoded and transcribed locally using <code>whisper.cpp</code>, and deleted immediately after the request finishes. Audio is not sent to third-party APIs.</li>
      <li><strong>OAuth records:</strong> Registered client metadata, short-lived authorization codes (5 minutes), and issued access/refresh tokens are stored on disk to validate Bearer requests.</li>
    </ul>
  </div>
</body>
</html>`;
}
