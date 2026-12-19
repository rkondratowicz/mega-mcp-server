import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { FileStore } from "./store.mjs";
import { OAuthServer } from "./oauth.mjs";
import { ToolRunner } from "./tools.mjs";
import { McpHandler } from "./mcp.mjs";
import { renderPlanHtml } from "./plan.mjs";

const MAX_BODY_BYTES = 16 * 1024 * 1024;

function readBody(req, limit = MAX_BODY_BYTES) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on("data", (chunk) => {
      total += chunk.length;
      if (total > limit) {
        reject(new Error("Request body too large"));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    req.on("error", reject);
  });
}

function sendJson(res, status, obj, extraHeaders = {}) {
  const payload = JSON.stringify(obj);
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Content-Length": Buffer.byteLength(payload),
    ...extraHeaders,
  });
  res.end(payload);
}

function sendHtml(res, status, html, extraHeaders = {}) {
  res.writeHead(status, {
    "Content-Type": "text/html; charset=utf-8",
    "Content-Length": Buffer.byteLength(html),
    ...extraHeaders,
  });
  res.end(html);
}

export function createAppServer({
  dataDir = process.env.DATA_DIR || path.resolve(process.cwd(), "data"),
  publicBaseUrl = process.env.PUBLIC_BASE_URL || "",
  ownerPasscode = process.env.OWNER_PASSCODE || "",
  signingSecret = process.env.SIGNING_SECRET || "",
  whisperBin = process.env.WHISPER_BIN || "/usr/local/bin/whisper-cli",
  whisperModel = process.env.WHISPER_MODEL || "/app/models/ggml-tiny.en-q5_1.bin",
  transcribeImpl = null,
  fetchImpl = fetch,
  allowLocalhostCimd = false,
  allowPrivateAudio = false,
} = {}) {
  if (!ownerPasscode) {
    throw new Error("OWNER_PASSCODE environment variable is required");
  }

  const resolvedSigningSecret =
    signingSecret || crypto.createHash("sha256").update(`signing:${ownerPasscode}`).digest("hex");

  const store = new FileStore(dataDir);

  const getBaseUrl = (req) => {
    if (publicBaseUrl) return publicBaseUrl.replace(/\/+$/, "");
    const proto = (req.headers["x-forwarded-proto"] || "http").split(",")[0].trim();
    const host = (req.headers["x-forwarded-host"] || req.headers.host || "localhost").split(",")[0].trim();
    return `${proto}://${host}`;
  };

  const oauth = new OAuthServer({
    store,
    getBaseUrl,
    ownerPasscode,
    signingSecret: resolvedSigningSecret,
    fetchImpl,
    allowLocalhostCimd,
  });

  const toolRunner = new ToolRunner({
    store,
    getBaseUrl,
    whisperBin,
    whisperModel,
    transcribeImpl,
    fetchImpl,
    allowPrivateAudio,
  });

  const mcp = new McpHandler({ toolRunner });

  const server = http.createServer(async (req, res) => {
    try {
      const baseUrl = getBaseUrl(req);
      const urlObj = new URL(req.url || "/", baseUrl);
      const pathname = urlObj.pathname;
      const method = (req.method || "GET").toUpperCase();

      // Health check
      if ((method === "GET" || method === "HEAD") && pathname === "/health") {
        if (method === "HEAD") {
          res.writeHead(200);
          return res.end();
        }
        return sendJson(res, 200, { ok: true });
      }

      // Plan documentation page (resource_documentation)
      if ((method === "GET" || method === "HEAD") && (pathname === "/" || pathname === "/plan")) {
        const html = renderPlanHtml(baseUrl);
        if (method === "HEAD") {
          res.writeHead(200, {
            "Content-Type": "text/html; charset=utf-8",
            "Content-Length": Buffer.byteLength(html),
          });
          return res.end();
        }
        return sendHtml(res, 200, html);
      }

      // Public uploaded files
      if ((method === "GET" || method === "HEAD") && pathname.startsWith("/files/")) {
        const parts = pathname.slice("/files/".length).split("/");
        if (parts.length !== 2) {
          res.writeHead(404);
          return res.end("Not found");
        }
        const id = parts[0];
        let filename;
        try {
          filename = decodeURIComponent(parts[1]);
        } catch {
          res.writeHead(400);
          return res.end("Bad filename");
        }
        const found = store.getUpload(id, filename);
        if (!found) {
          res.writeHead(404);
          return res.end("Not found");
        }
        const stat = fs.statSync(found.filePath);
        res.writeHead(200, {
          "Content-Type": found.meta.contentType || "application/octet-stream",
          "Content-Length": stat.size,
          "X-Content-Type-Options": "nosniff",
          "Access-Control-Allow-Origin": "*",
          "Cache-Control": "public, max-age=3600",
        });
        if (method === "HEAD") {
          return res.end();
        }
        fs.createReadStream(found.filePath).pipe(res);
        return;
      }

      // OAuth 2.0 Protected Resource Metadata (RFC 9728)
      if (
        method === "GET" &&
        (pathname === "/.well-known/oauth-protected-resource" ||
          pathname === "/.well-known/oauth-protected-resource/mcp")
      ) {
        return sendJson(res, 200, oauth.getProtectedResourceMetadata(req), {
          "Cache-Control": "no-store",
        });
      }

      // OAuth 2.0 Authorization Server Metadata (RFC 8414) + OIDC compat
      if (
        method === "GET" &&
        (pathname === "/.well-known/oauth-authorization-server" ||
          pathname === "/.well-known/openid-configuration")
      ) {
        return sendJson(res, 200, oauth.getAuthorizationServerMetadata(req), {
          "Cache-Control": "no-store",
        });
      }

      // Dynamic Client Registration (RFC 7591)
      if (method === "POST" && pathname === "/oauth/register") {
        const raw = await readBody(req, 64 * 1024);
        let body;
        try {
          body = JSON.parse(raw);
        } catch {
          return sendJson(res, 400, { error: "invalid_client_metadata", error_description: "Malformed JSON" });
        }
        const result = oauth.registerClient(body);
        return sendJson(res, result.status, result.body, { "Cache-Control": "no-store" });
      }

      // OAuth Authorization Endpoint
      if (pathname === "/oauth/authorize") {
        if (method === "GET") {
          const validated = await oauth.validateAuthorizeParams(urlObj.searchParams, baseUrl);
          if (!validated.ok) {
            if (validated.canRedirect) {
              const loc = oauth.buildRedirectUrl(validated.redirectUri, baseUrl, {
                error: validated.error,
                error_description: validated.errorDescription,
                state: validated.state,
              });
              res.writeHead(302, { Location: loc });
              return res.end();
            }
            return sendHtml(res, 400, `<h1>Authorization Error</h1><p>${validated.errorDescription}</p>`);
          }
          return sendHtml(res, 200, oauth.renderConsentPage({ req, validated }), {
            "Cache-Control": "no-store",
          });
        }
        if (method === "POST") {
          const raw = await readBody(req, 64 * 1024);
          const formParams = new URLSearchParams(raw);
          const result = await oauth.handleAuthorizePost(req, formParams);
          if (result.status === 302) {
            const headers = { Location: result.location, "Cache-Control": "no-store" };
            if (result.cookie) headers["Set-Cookie"] = result.cookie;
            res.writeHead(302, headers);
            return res.end();
          }
          return sendHtml(res, result.status, result.html, { "Cache-Control": "no-store" });
        }
      }

      // OAuth Token Endpoint
      if (method === "POST" && pathname === "/oauth/token") {
        const raw = await readBody(req, 64 * 1024);
        const ct = (req.headers["content-type"] || "").toLowerCase();
        let params;
        if (ct.includes("application/json")) {
          try {
            const parsed = JSON.parse(raw);
            params = new URLSearchParams(
              Object.entries(parsed).map(([k, v]) => [k, String(v ?? "")])
            );
          } catch {
            return sendJson(res, 400, { error: "invalid_request", error_description: "Malformed JSON" });
          }
        } else {
          params = new URLSearchParams(raw);
        }
        const result = await oauth.handleTokenPost(req, params);
        return sendJson(res, result.status, result.body, {
          "Cache-Control": "no-store",
          Pragma: "no-cache",
        });
      }

      // MCP Endpoint
      if (pathname === "/mcp") {
        // Validate Origin header (DNS rebinding protection)
        const origin = req.headers.origin;
        if (origin) {
          const allowedOrigin = new URL(baseUrl).origin;
          if (origin !== allowedOrigin) {
            return sendJson(res, 403, {
              jsonrpc: "2.0",
              error: { code: -32000, message: "Forbidden Origin" },
            });
          }
        }

        if (method === "GET" || method === "DELETE") {
          res.writeHead(405, { Allow: "POST" });
          return res.end("Method Not Allowed");
        }

        if (method !== "POST") {
          res.writeHead(405, { Allow: "POST" });
          return res.end("Method Not Allowed");
        }

        // Authenticate Bearer token
        const authCheck = oauth.verifyBearerToken(req, urlObj);
        if (!authCheck.ok) {
          return sendJson(
            res,
            401,
            { error: authCheck.error, error_description: authCheck.description },
            {
              "WWW-Authenticate": oauth.wwwAuthenticateHeader(req, {
                error: authCheck.error,
                errorDescription: authCheck.description,
              }),
            }
          );
        }

        const raw = await readBody(req, MAX_BODY_BYTES);
        let body;
        try {
          body = JSON.parse(raw);
        } catch {
          return sendJson(res, 400, {
            jsonrpc: "2.0",
            id: null,
            error: { code: -32700, message: "Parse error" },
          });
        }

        const result = await mcp.handlePost(req, body);
        if (result.status === 202 || result.body === null) {
          res.writeHead(202);
          return res.end();
        }
        return sendJson(res, result.status, result.body);
      }

      res.writeHead(404, { "Content-Type": "text/plain; charset=utf-8" });
      res.end("Not found");
    } catch (err) {
      console.error("[server error]", err);
      if (!res.headersSent) {
        sendJson(res, 500, { error: "internal_server_error" });
      }
    }
  });

  return { server, store, oauth };
}

// Start when run directly
if (process.argv[1] && path.resolve(process.argv[1]) === path.resolve(new URL(import.meta.url).pathname)) {
  const port = Number(process.env.PORT || 8080);
  const host = process.env.HOST || "0.0.0.0";
  const { server } = createAppServer();
  server.listen(port, host, () => {
    console.log(`mega-mcp-server listening on http://${host}:${port}`);
  });
}
