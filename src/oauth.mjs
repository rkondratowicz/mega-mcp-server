import crypto from "node:crypto";
import dns from "node:dns/promises";
import net from "node:net";

const CODE_TTL_MS = 5 * 60 * 1000;
const ACCESS_TOKEN_TTL_SEC = 24 * 60 * 60;
const REFRESH_TOKEN_TTL_MS = 7 * 24 * 60 * 60 * 1000;
const OWNER_COOKIE_TTL_MS = 12 * 60 * 60 * 1000;

function sha256Base64Url(str) {
  return crypto.createHash("sha256").update(str, "utf8").digest("base64url");
}

function timingSafeStrEq(a, b) {
  const ha = crypto.createHash("sha256").update(String(a)).digest();
  const hb = crypto.createHash("sha256").update(String(b)).digest();
  return crypto.timingSafeEqual(ha, hb);
}

function escHtml(s) {
  return String(s ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function isPrivateIp(ip) {
  if (net.isIPv4(ip)) {
    const parts = ip.split(".").map(Number);
    if (parts[0] === 10) return true;
    if (parts[0] === 127) return true;
    if (parts[0] === 0) return true;
    if (parts[0] === 169 && parts[1] === 254) return true;
    if (parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31) return true;
    if (parts[0] === 192 && parts[1] === 168) return true;
    return false;
  }
  if (net.isIPv6(ip)) {
    const lower = ip.toLowerCase();
    if (lower === "::1" || lower === "::") return true;
    if (lower.startsWith("fc") || lower.startsWith("fd") || lower.startsWith("fe80")) return true;
    if (lower.startsWith("::ffff:")) return isPrivateIp(lower.slice(7));
    return false;
  }
  return true;
}

export async function assertPublicUrl(rawUrl, { allowOrigins = [], allowPrivate = false } = {}) {
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error("Invalid URL");
  }
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    throw new Error("Unsupported URL protocol");
  }
  if (allowPrivate || allowOrigins.includes(parsed.origin)) {
    return parsed;
  }
  const host = parsed.hostname.toLowerCase();
  if (host === "localhost" || host.endsWith(".local") || host.endsWith(".internal")) {
    throw new Error("Private host not allowed");
  }
  if (net.isIP(host)) {
    if (isPrivateIp(host)) throw new Error("Private IP not allowed");
    return parsed;
  }
  const addrs = await dns.lookup(host, { all: true });
  if (!addrs.length || addrs.some((a) => isPrivateIp(a.address))) {
    throw new Error("Private IP not allowed");
  }
  return parsed;
}

function isValidRedirectUri(uri) {
  try {
    const u = new URL(uri);
    if (u.hash) return false;
    if (u.protocol === "https:") return true;
    if (
      u.protocol === "http:" &&
      (u.hostname === "localhost" || u.hostname === "127.0.0.1" || u.hostname === "[::1]")
    ) {
      return true;
    }
    return false;
  } catch {
    return false;
  }
}

function normalizeResource(uri) {
  if (!uri) return "";
  try {
    const u = new URL(uri);
    u.hash = "";
    const pathname = u.pathname === "/" ? "" : u.pathname.replace(/\/+$/, "");
    return `${u.protocol.toLowerCase()}//${u.host.toLowerCase()}${pathname}`;
  } catch {
    return "";
  }
}

function parseCookies(req) {
  const out = {};
  const header = req.headers.cookie || "";
  for (const part of header.split(";")) {
    const idx = part.indexOf("=");
    if (idx === -1) continue;
    const k = part.slice(0, idx).trim();
    const v = part.slice(idx + 1).trim();
    if (k) out[k] = decodeURIComponent(v);
  }
  return out;
}

export class OAuthServer {
  constructor({ store, getBaseUrl, ownerPasscode, signingSecret, fetchImpl = fetch, allowLocalhostCimd = false }) {
    this.store = store;
    this.getBaseUrl = getBaseUrl;
    this.ownerPasscode = ownerPasscode;
    this.signingSecret = signingSecret || crypto.randomBytes(32).toString("hex");
    this.fetchImpl = fetchImpl;
    this.allowLocalhostCimd = allowLocalhostCimd;
    this.cimdCache = new Map();
  }

  isValidResourceForServer(resource, baseUrl) {
    if (!resource) return true;
    const norm = normalizeResource(resource);
    const normBase = normalizeResource(baseUrl);
    const normMcp = normalizeResource(`${baseUrl}/mcp`);
    return norm === normBase || norm === normMcp;
  }

  getProtectedResourceMetadata(req) {
    const baseUrl = this.getBaseUrl(req);
    return {
      resource: `${baseUrl}/mcp`,
      authorization_servers: [baseUrl],
      scopes_supported: ["mcp:tools"],
      bearer_methods_supported: ["header"],
      resource_documentation: `${baseUrl}/plan`,
    };
  }

  getAuthorizationServerMetadata(req) {
    const baseUrl = this.getBaseUrl(req);
    return {
      issuer: baseUrl,
      authorization_endpoint: `${baseUrl}/oauth/authorize`,
      token_endpoint: `${baseUrl}/oauth/token`,
      registration_endpoint: `${baseUrl}/oauth/register`,
      response_types_supported: ["code"],
      grant_types_supported: ["authorization_code", "refresh_token"],
      code_challenge_methods_supported: ["S256"],
      token_endpoint_auth_methods_supported: ["none", "client_secret_post", "client_secret_basic"],
      scopes_supported: ["mcp:tools"],
      client_id_metadata_document_supported: true,
      authorization_response_iss_parameter_supported: true,
    };
  }

  wwwAuthenticateHeader(req, { error, errorDescription, scope = "mcp:tools" } = {}) {
    const baseUrl = this.getBaseUrl(req);
    const parts = [
      `resource_metadata="${baseUrl}/.well-known/oauth-protected-resource"`,
      `scope="${scope}"`,
    ];
    if (error) parts.push(`error="${error}"`);
    if (errorDescription) parts.push(`error_description="${errorDescription.replaceAll('"', "'")}"`);
    return `Bearer ${parts.join(", ")}`;
  }

  _signValue(payload) {
    const data = Buffer.from(JSON.stringify(payload), "utf8").toString("base64url");
    const sig = crypto.createHmac("sha256", this.signingSecret).update(data).digest("base64url");
    return `${data}.${sig}`;
  }

  _verifySignedValue(token) {
    if (!token || typeof token !== "string") return null;
    const parts = token.split(".");
    if (parts.length !== 2) return null;
    const [data, sig] = parts;
    const expected = crypto.createHmac("sha256", this.signingSecret).update(data).digest("base64url");
    if (!timingSafeStrEq(sig, expected)) return null;
    try {
      const payload = JSON.parse(Buffer.from(data, "base64url").toString("utf8"));
      if (payload.exp && Date.now() > payload.exp) return null;
      return payload;
    } catch {
      return null;
    }
  }

  hasValidOwnerCookie(req) {
    const cookies = parseCookies(req);
    const verified = this._verifySignedValue(cookies.mcp_owner);
    return Boolean(verified && verified.owner === true);
  }

  makeOwnerCookie(req) {
    const baseUrl = this.getBaseUrl(req);
    const val = this._signValue({ owner: true, exp: Date.now() + OWNER_COOKIE_TTL_MS });
    const secure = baseUrl.startsWith("https://") ? "; Secure" : "";
    return `mcp_owner=${encodeURIComponent(val)}; HttpOnly; SameSite=Lax; Path=/oauth${secure}; Max-Age=${Math.floor(OWNER_COOKIE_TTL_MS / 1000)}`;
  }

  async resolveClient(clientId) {
    if (!clientId || typeof clientId !== "string") return null;
    if (this.store.oauth.clients[clientId]) {
      return this.store.oauth.clients[clientId];
    }
    if (clientId.startsWith("https://") || (this.allowLocalhostCimd && clientId.startsWith("http://"))) {
      return this.fetchCimdClient(clientId);
    }
    return null;
  }

  async fetchCimdClient(clientId) {
    const cached = this.cimdCache.get(clientId);
    if (cached && cached.expiresAt > Date.now()) {
      return cached.client;
    }
    let parsed;
    try {
      parsed = await assertPublicUrl(clientId, { allowPrivate: this.allowLocalhostCimd });
    } catch {
      return null;
    }
    if (!this.allowLocalhostCimd && parsed.protocol !== "https:") return null;
    if (!parsed.pathname || parsed.pathname === "/") return null;

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 8000);
    try {
      const res = await this.fetchImpl(clientId, {
        method: "GET",
        headers: { Accept: "application/json" },
        signal: controller.signal,
      });
      if (!res.ok) return null;
      const text = await res.text();
      if (text.length > 65536) return null;
      const doc = JSON.parse(text);
      if (doc.client_id !== clientId) return null;
      if (typeof doc.client_name !== "string" || !doc.client_name.trim()) return null;
      if (!Array.isArray(doc.redirect_uris) || !doc.redirect_uris.length) return null;
      if (!doc.redirect_uris.every((u) => typeof u === "string" && isValidRedirectUri(u))) return null;

      const client = {
        client_id: doc.client_id,
        client_name: doc.client_name,
        redirect_uris: doc.redirect_uris,
        token_endpoint_auth_method: doc.token_endpoint_auth_method || "none",
        grant_types: Array.isArray(doc.grant_types) ? doc.grant_types : ["authorization_code"],
        response_types: Array.isArray(doc.response_types) ? doc.response_types : ["code"],
        cimd: true,
      };
      this.cimdCache.set(clientId, { client, expiresAt: Date.now() + 5 * 60 * 1000 });
      return client;
    } catch {
      return null;
    } finally {
      clearTimeout(timer);
    }
  }

  registerClient(body) {
    if (!body || typeof body !== "object") {
      return { status: 400, body: { error: "invalid_client_metadata", error_description: "Expected JSON object" } };
    }
    const redirectUris = body.redirect_uris;
    if (!Array.isArray(redirectUris) || redirectUris.length === 0 || !redirectUris.every(isValidRedirectUri)) {
      return {
        status: 400,
        body: { error: "invalid_redirect_uri", error_description: "redirect_uris must be a non-empty list of valid URIs" },
      };
    }
    const authMethod = body.token_endpoint_auth_method || "none";
    if (!["none", "client_secret_post", "client_secret_basic"].includes(authMethod)) {
      return {
        status: 400,
        body: { error: "invalid_client_metadata", error_description: "Unsupported token_endpoint_auth_method" },
      };
    }
    const clientId = `mcp_client_${crypto.randomBytes(16).toString("hex")}`;
    const issuedAt = Math.floor(Date.now() / 1000);
    const client = {
      client_id: clientId,
      client_name: typeof body.client_name === "string" && body.client_name.trim() ? body.client_name.trim() : "MCP Client",
      redirect_uris: redirectUris,
      grant_types: Array.isArray(body.grant_types) ? body.grant_types : ["authorization_code", "refresh_token"],
      response_types: Array.isArray(body.response_types) ? body.response_types : ["code"],
      token_endpoint_auth_method: authMethod,
      client_id_issued_at: issuedAt,
    };
    if (authMethod !== "none") {
      client.client_secret = `mcp_secret_${crypto.randomBytes(24).toString("base64url")}`;
      client.client_secret_expires_at = 0;
    }
    this.store.oauth.clients[clientId] = client;
    this.store.saveOAuth();
    return { status: 201, body: client };
  }

  async validateAuthorizeParams(params, baseUrl) {
    const clientId = params.get("client_id") || "";
    const redirectUri = params.get("redirect_uri") || "";
    const responseType = params.get("response_type") || "";
    const codeChallenge = params.get("code_challenge") || "";
    const codeChallengeMethod = params.get("code_challenge_method") || "";
    const state = params.get("state") || "";
    const scope = params.get("scope") || "mcp:tools";
    const resource = params.get("resource") || "";

    const client = await this.resolveClient(clientId);
    if (!client) {
      return { error: "invalid_client", errorDescription: "Unknown or invalid client_id", canRedirect: false };
    }
    if (!redirectUri || !client.redirect_uris.includes(redirectUri)) {
      return { error: "invalid_request", errorDescription: "redirect_uri is missing or not registered for this client", canRedirect: false };
    }
    if (responseType !== "code") {
      return { error: "unsupported_response_type", errorDescription: "Only response_type=code is supported", canRedirect: true, redirectUri, state };
    }
    if (!codeChallenge || codeChallengeMethod !== "S256") {
      return { error: "invalid_request", errorDescription: "PKCE with code_challenge_method=S256 is required", canRedirect: true, redirectUri, state };
    }
    if (resource && !this.isValidResourceForServer(resource, baseUrl)) {
      return { error: "invalid_target", errorDescription: "Requested resource does not match this MCP server", canRedirect: true, redirectUri, state };
    }
    return {
      ok: true,
      client,
      clientId,
      redirectUri,
      codeChallenge,
      codeChallengeMethod,
      state,
      scope,
      resource: resource || `${baseUrl}/mcp`,
    };
  }

  buildRedirectUrl(redirectUri, baseUrl, paramsObj) {
    const u = new URL(redirectUri);
    for (const [k, v] of Object.entries(paramsObj)) {
      if (v !== undefined && v !== null && v !== "") u.searchParams.set(k, v);
    }
    u.searchParams.set("iss", baseUrl);
    return u.toString();
  }

  renderConsentPage({ req, validated, errorMessage = "" }) {
    const isOwner = this.hasValidOwnerCookie(req);
    const csrf = this._signValue({
      csrf: true,
      clientId: validated.clientId,
      redirectUri: validated.redirectUri,
      exp: Date.now() + 15 * 60 * 1000,
    });
    return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Authorize MCP Client</title>
  <style>
    body { font-family: system-ui, -apple-system, sans-serif; max-width: 520px; margin: 3rem auto; padding: 0 1.25rem; color: #111827; line-height: 1.5; }
    .box { border: 1px solid #d1d5db; border-radius: 10px; padding: 1.5rem; }
    h1 { margin-top: 0; font-size: 1.35rem; }
    .meta { background: #f9fafb; border: 1px solid #e5e7eb; border-radius: 6px; padding: 0.75rem; font-size: 0.9rem; word-break: break-all; margin: 1rem 0; }
    .err { background: #fef2f2; color: #991b1b; border: 1px solid #fecaca; border-radius: 6px; padding: 0.65rem; margin-bottom: 1rem; }
    label { display: block; font-weight: 600; margin-bottom: 0.35rem; }
    input[type="password"] { width: 100%; box-sizing: border-box; padding: 0.6rem; border: 1px solid #9ca3af; border-radius: 6px; font-size: 1rem; margin-bottom: 1rem; }
    .actions { display: flex; gap: 0.75rem; margin-top: 1rem; }
    button { flex: 1; padding: 0.65rem 1rem; border-radius: 6px; border: 1px solid transparent; font-size: 1rem; cursor: pointer; font-weight: 600; }
    .approve { background: #0f766e; color: white; }
    .deny { background: #f3f4f6; color: #111827; border-color: #d1d5db; }
  </style>
</head>
<body>
  <div class="box">
    <h1>Authorize MCP Access</h1>
    <p><strong>${escHtml(validated.client.client_name)}</strong> is requesting access to your MEGA MCP Server tools (<code>memo_write</code>, <code>memo_search</code>, <code>upload</code>, <code>transcribe</code>).</p>
    <div class="meta">
      <div><strong>Client ID:</strong> ${escHtml(validated.clientId)}</div>
      <div><strong>Redirect URI:</strong> ${escHtml(validated.redirectUri)}</div>
      <div><strong>Resource:</strong> ${escHtml(validated.resource)}</div>
      <div><strong>Scope:</strong> ${escHtml(validated.scope)}</div>
    </div>
    ${errorMessage ? `<div class="err">${escHtml(errorMessage)}</div>` : ""}
    <form method="POST" action="/oauth/authorize">
      <input type="hidden" name="csrf" value="${escHtml(csrf)}">
      <input type="hidden" name="client_id" value="${escHtml(validated.clientId)}">
      <input type="hidden" name="redirect_uri" value="${escHtml(validated.redirectUri)}">
      <input type="hidden" name="response_type" value="code">
      <input type="hidden" name="code_challenge" value="${escHtml(validated.codeChallenge)}">
      <input type="hidden" name="code_challenge_method" value="${escHtml(validated.codeChallengeMethod)}">
      <input type="hidden" name="state" value="${escHtml(validated.state)}">
      <input type="hidden" name="scope" value="${escHtml(validated.scope)}">
      <input type="hidden" name="resource" value="${escHtml(validated.resource)}">
      ${
        isOwner
          ? `<p>Signed in as server owner.</p>`
          : `<label for="passcode">Owner Passcode</label>
             <input id="passcode" name="passcode" type="password" autocomplete="current-password" required autofocus>`
      }
      <div class="actions">
        <button type="submit" name="decision" value="approve" class="approve">Approve</button>
        <button type="submit" name="decision" value="deny" class="deny" formnovalidate>Deny</button>
      </div>
    </form>
  </div>
</body>
</html>`;
  }

  async handleAuthorizePost(req, formParams) {
    const baseUrl = this.getBaseUrl(req);
    const validated = await this.validateAuthorizeParams(formParams, baseUrl);
    if (!validated.ok) {
      if (validated.canRedirect) {
        return {
          status: 302,
          location: this.buildRedirectUrl(validated.redirectUri, baseUrl, {
            error: validated.error,
            error_description: validated.errorDescription,
            state: validated.state,
          }),
        };
      }
      return { status: 400, html: `<p>${escHtml(validated.errorDescription)}</p>` };
    }

    const csrfPayload = this._verifySignedValue(formParams.get("csrf") || "");
    if (!csrfPayload || !csrfPayload.csrf || csrfPayload.clientId !== validated.clientId) {
      return {
        status: 400,
        html: this.renderConsentPage({ req, validated, errorMessage: "Session expired. Please submit again." }),
      };
    }

    if (formParams.get("decision") === "deny") {
      return {
        status: 302,
        location: this.buildRedirectUrl(validated.redirectUri, baseUrl, {
          error: "access_denied",
          error_description: "The owner denied the authorization request",
          state: validated.state,
        }),
      };
    }

    const alreadyOwner = this.hasValidOwnerCookie(req);
    const passcode = formParams.get("passcode") || "";
    if (!alreadyOwner && !timingSafeStrEq(passcode, this.ownerPasscode)) {
      return {
        status: 401,
        html: this.renderConsentPage({ req, validated, errorMessage: "Invalid owner passcode." }),
      };
    }

    const code = crypto.randomBytes(32).toString("base64url");
    this.store.oauth.codes[code] = {
      code,
      clientId: validated.clientId,
      redirectUri: validated.redirectUri,
      codeChallenge: validated.codeChallenge,
      resource: validated.resource,
      scope: validated.scope,
      expiresAt: Date.now() + CODE_TTL_MS,
    };
    this.store.saveOAuth();

    return {
      status: 302,
      cookie: this.makeOwnerCookie(req),
      location: this.buildRedirectUrl(validated.redirectUri, baseUrl, {
        code,
        state: validated.state,
      }),
    };
  }

  async handleTokenPost(req, params) {
    const baseUrl = this.getBaseUrl(req);
    let clientId = params.get("client_id") || "";
    let clientSecret = params.get("client_secret") || "";

    const authHeader = req.headers.authorization || "";
    if (authHeader.startsWith("Basic ")) {
      try {
        const decoded = Buffer.from(authHeader.slice(6), "base64").toString("utf8");
        const sep = decoded.indexOf(":");
        if (sep !== -1) {
          clientId = decodeURIComponent(decoded.slice(0, sep));
          clientSecret = decodeURIComponent(decoded.slice(sep + 1));
        }
      } catch {
        return { status: 401, body: { error: "invalid_client", error_description: "Malformed Basic authorization" } };
      }
    }

    const grantType = params.get("grant_type") || "";
    if (grantType === "authorization_code") {
      const code = params.get("code") || "";
      const redirectUri = params.get("redirect_uri") || "";
      const codeVerifier = params.get("code_verifier") || "";
      const resource = params.get("resource") || "";

      const record = this.store.oauth.codes[code];
      if (!record) {
        return { status: 400, body: { error: "invalid_grant", error_description: "Invalid or already used authorization code" } };
      }
      delete this.store.oauth.codes[code];
      this.store.saveOAuth();

      if (Date.now() > record.expiresAt) {
        return { status: 400, body: { error: "invalid_grant", error_description: "Authorization code expired" } };
      }
      if (!clientId || record.clientId !== clientId) {
        return { status: 400, body: { error: "invalid_grant", error_description: "client_id mismatch" } };
      }
      const client = await this.resolveClient(clientId);
      if (client && client.client_secret && !timingSafeStrEq(clientSecret, client.client_secret)) {
        return { status: 401, body: { error: "invalid_client", error_description: "Invalid client credentials" } };
      }
      if (redirectUri && record.redirectUri !== redirectUri) {
        return { status: 400, body: { error: "invalid_grant", error_description: "redirect_uri mismatch" } };
      }
      if (!codeVerifier || !timingSafeStrEq(sha256Base64Url(codeVerifier), record.codeChallenge)) {
        return { status: 400, body: { error: "invalid_grant", error_description: "Invalid PKCE code_verifier" } };
      }
      if (resource && !this.isValidResourceForServer(resource, baseUrl)) {
        return { status: 400, body: { error: "invalid_target", error_description: "Requested resource does not match this MCP server" } };
      }

      const aud = resource || record.resource || `${baseUrl}/mcp`;
      return this._issueTokens({ clientId, aud, scope: record.scope || "mcp:tools" });
    }

    if (grantType === "refresh_token") {
      const refreshToken = params.get("refresh_token") || "";
      const resource = params.get("resource") || "";
      const record = this.store.oauth.refreshTokens[refreshToken];
      if (!record || Date.now() > record.expiresAt) {
        return { status: 400, body: { error: "invalid_grant", error_description: "Invalid or expired refresh token" } };
      }
      if (clientId && record.clientId !== clientId) {
        return { status: 400, body: { error: "invalid_grant", error_description: "client_id mismatch" } };
      }
      if (resource && !this.isValidResourceForServer(resource, baseUrl)) {
        return { status: 400, body: { error: "invalid_target", error_description: "Requested resource does not match this MCP server" } };
      }
      delete this.store.oauth.refreshTokens[refreshToken];
      return this._issueTokens({
        clientId: record.clientId,
        aud: resource || record.aud,
        scope: record.scope || "mcp:tools",
      });
    }

    return { status: 400, body: { error: "unsupported_grant_type", error_description: "Unsupported grant_type" } };
  }

  _issueTokens({ clientId, aud, scope }) {
    const accessToken = `mcp_at_${crypto.randomBytes(32).toString("base64url")}`;
    const refreshToken = `mcp_rt_${crypto.randomBytes(32).toString("base64url")}`;
    this.store.oauth.tokens[accessToken] = {
      clientId,
      aud,
      scope,
      expiresAt: Date.now() + ACCESS_TOKEN_TTL_SEC * 1000,
    };
    this.store.oauth.refreshTokens[refreshToken] = {
      clientId,
      aud,
      scope,
      expiresAt: Date.now() + REFRESH_TOKEN_TTL_MS,
    };
    this.store.saveOAuth();
    return {
      status: 200,
      body: {
        access_token: accessToken,
        token_type: "Bearer",
        expires_in: ACCESS_TOKEN_TTL_SEC,
        refresh_token: refreshToken,
        scope,
      },
    };
  }

  verifyBearerToken(req, urlObj) {
    if (urlObj.searchParams.has("access_token")) {
      return { ok: false, error: "invalid_request", description: "Access token must not be passed in query string" };
    }
    const auth = req.headers.authorization || "";
    if (!auth.startsWith("Bearer ")) {
      return { ok: false, error: "invalid_token", description: "Missing Bearer access token" };
    }
    const token = auth.slice(7).trim();
    const record = this.store.oauth.tokens[token];
    if (!record) {
      return { ok: false, error: "invalid_token", description: "Unknown access token" };
    }
    if (Date.now() > record.expiresAt) {
      delete this.store.oauth.tokens[token];
      this.store.saveOAuth();
      return { ok: false, error: "invalid_token", description: "Access token expired" };
    }
    const baseUrl = this.getBaseUrl(req);
    if (!this.isValidResourceForServer(record.aud, baseUrl)) {
      return { ok: false, error: "invalid_token", description: "Access token audience mismatch" };
    }
    return { ok: true, token: record };
  }
}
