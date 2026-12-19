import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { createAppServer } from "../src/server.mjs";

function listen(server) {
  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      const { port } = server.address();
      resolve(`http://127.0.0.1:${port}`);
    });
  });
}

function close(server) {
  return new Promise((resolve) => server.close(resolve));
}

function pkcePair() {
  const verifier = crypto.randomBytes(32).toString("base64url");
  const challenge = crypto.createHash("sha256").update(verifier).digest("base64url");
  return { verifier, challenge };
}

test("Full OAuth 2.1 (DCR + CIMD + PKCE + RFC 9207) and Dual-Era MCP (2026-07-28 & 2025-11-25)", async () => {
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), "mcp-test-data-"));
  const passcode = "test-owner-secret-123";

  // Mock CIMD + audio fixture server
  const fixtureServer = http.createServer((req, res) => {
    if (req.url === "/client-meta.json") {
      const host = req.headers.host;
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          client_id: `http://${host}/client-meta.json`,
          client_name: "Course CIMD Client",
          redirect_uris: ["http://127.0.0.1:9999/cb"],
          grant_types: ["authorization_code"],
          response_types: ["code"],
          token_endpoint_auth_method: "none",
        })
      );
      return;
    }
    if (req.url === "/sample.wav") {
      res.writeHead(200, { "Content-Type": "audio/wav" });
      res.end(Buffer.from("RIFF0000WAVEfmt "));
      return;
    }
    if (req.url === "/login") {
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
      res.end("<!doctype html><html><body>Sign in</body></html>");
      return;
    }
    res.writeHead(404);
    res.end("not found");
  });

  const fixtureUrl = await listen(fixtureServer);

  const { server } = createAppServer({
    dataDir,
    ownerPasscode: passcode,
    allowLocalhostCimd: true,
    allowPrivateAudio: true,
    transcribeImpl: async (buf) => {
      assert.ok(buf.length > 0);
      return {
        segments: [
          { start: 0, end: 2.5, text: "Hello from test audio." },
          { start: 2.5, end: 5.0, text: "Code is ALPHA-42." },
        ],
      };
    },
  });

  const baseUrl = await listen(server);

  try {
    // 1. Unauthenticated /mcp -> 401 + WWW-Authenticate
    const unauth = await fetch(`${baseUrl}/mcp`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
    });
    assert.equal(unauth.status, 401);
    const wwwAuth = unauth.headers.get("www-authenticate") || "";
    assert.match(wwwAuth, /resource_metadata=/);

    // 2. Protected Resource Metadata + /plan
    for (const prmPath of ["/.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource/mcp"]) {
      const prmRes = await fetch(`${baseUrl}${prmPath}`);
      assert.equal(prmRes.status, 200);
      const prm = await prmRes.json();
      assert.equal(prm.resource, `${baseUrl}/mcp`);
      assert.deepEqual(prm.authorization_servers, [baseUrl]);
      assert.equal(prm.resource_documentation, `${baseUrl}/plan`);
    }

    const planRes = await fetch(`${baseUrl}/plan`);
    assert.equal(planRes.status, 200);
    const planHtml = await planRes.text();
    assert.match(planHtml, /memo_write/);
    assert.match(planHtml, /OAuth 2\.1/);

    // 3. Authorization Server Metadata
    const asRes = await fetch(`${baseUrl}/.well-known/oauth-authorization-server`);
    assert.equal(asRes.status, 200);
    const asMeta = await asRes.json();
    assert.equal(asMeta.issuer, baseUrl);
    assert.equal(asMeta.client_id_metadata_document_supported, true);
    assert.equal(asMeta.authorization_response_iss_parameter_supported, true);

    // 4. DCR + PKCE + Owner consent
    const regRes = await fetch(`${baseUrl}/oauth/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        client_name: "Test DCR Client",
        redirect_uris: ["http://127.0.0.1:9998/callback"],
        token_endpoint_auth_method: "none",
      }),
    });
    assert.equal(regRes.status, 201);
    const dcrClient = await regRes.json();
    assert.ok(dcrClient.client_id);

    const pkce = pkcePair();
    const authUrl = new URL(`${baseUrl}/oauth/authorize`);
    authUrl.searchParams.set("response_type", "code");
    authUrl.searchParams.set("client_id", dcrClient.client_id);
    authUrl.searchParams.set("redirect_uri", "http://127.0.0.1:9998/callback");
    authUrl.searchParams.set("code_challenge", pkce.challenge);
    authUrl.searchParams.set("code_challenge_method", "S256");
    authUrl.searchParams.set("state", "xyz-state");
    authUrl.searchParams.set("resource", `${baseUrl}/mcp`);

    const consentGet = await fetch(authUrl);
    assert.equal(consentGet.status, 200);
    const consentHtml = await consentGet.text();
    const csrfMatch = consentHtml.match(/name="csrf" value="([^"]+)"/);
    assert.ok(csrfMatch);
    const csrf = csrfMatch[1];

    // Wrong passcode -> 401
    const badPost = await fetch(`${baseUrl}/oauth/authorize`, {
      method: "POST",
      redirect: "manual",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        csrf,
        client_id: dcrClient.client_id,
        redirect_uri: "http://127.0.0.1:9998/callback",
        response_type: "code",
        code_challenge: pkce.challenge,
        code_challenge_method: "S256",
        state: "xyz-state",
        scope: "mcp:tools",
        resource: `${baseUrl}/mcp`,
        passcode: "wrong",
        decision: "approve",
      }),
    });
    assert.equal(badPost.status, 401);

    // Correct passcode -> 302 with code, state, iss
    const goodPost = await fetch(`${baseUrl}/oauth/authorize`, {
      method: "POST",
      redirect: "manual",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        csrf,
        client_id: dcrClient.client_id,
        redirect_uri: "http://127.0.0.1:9998/callback",
        response_type: "code",
        code_challenge: pkce.challenge,
        code_challenge_method: "S256",
        state: "xyz-state",
        scope: "mcp:tools",
        resource: `${baseUrl}/mcp`,
        passcode,
        decision: "approve",
      }),
    });
    assert.equal(goodPost.status, 302);
    const loc = new URL(goodPost.headers.get("location"));
    assert.equal(loc.searchParams.get("state"), "xyz-state");
    assert.equal(loc.searchParams.get("iss"), baseUrl);
    const code = loc.searchParams.get("code");
    assert.ok(code);

    // Token exchange
    const tokRes = await fetch(`${baseUrl}/oauth/token`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        code,
        client_id: dcrClient.client_id,
        redirect_uri: "http://127.0.0.1:9998/callback",
        code_verifier: pkce.verifier,
        resource: `${baseUrl}/mcp`,
      }),
    });
    assert.equal(tokRes.status, 200);
    const tok = await tokRes.json();
    assert.equal(tok.token_type, "Bearer");
    assert.ok(tok.access_token);

    // 5. CIMD flow
    const cimdClientId = `${fixtureUrl}/client-meta.json`;
    const pkce2 = pkcePair();
    const cimdAuthUrl = new URL(`${baseUrl}/oauth/authorize`);
    cimdAuthUrl.searchParams.set("response_type", "code");
    cimdAuthUrl.searchParams.set("client_id", cimdClientId);
    cimdAuthUrl.searchParams.set("redirect_uri", "http://127.0.0.1:9999/cb");
    cimdAuthUrl.searchParams.set("code_challenge", pkce2.challenge);
    cimdAuthUrl.searchParams.set("code_challenge_method", "S256");
    cimdAuthUrl.searchParams.set("resource", `${baseUrl}/mcp`);

    const cimdGet = await fetch(cimdAuthUrl);
    assert.equal(cimdGet.status, 200);
    const cimdHtml = await cimdGet.text();
    assert.match(cimdHtml, /Course CIMD Client/);

    // 6. Modern MCP 2026-07-28 requests
    const modernMeta = {
      "io.modelcontextprotocol/protocolVersion": "2026-07-28",
      "io.modelcontextprotocol/clientInfo": { name: "TestClient", version: "1.0.0" },
      "io.modelcontextprotocol/clientCapabilities": {},
    };

    const mcpPost = (body, extraHeaders = {}) =>
      fetch(`${baseUrl}/mcp`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Accept: "application/json, text/event-stream",
          Authorization: `Bearer ${tok.access_token}`,
          ...extraHeaders,
        },
        body: JSON.stringify(body),
      });

    // GET /mcp -> 405
    const getMcp = await fetch(`${baseUrl}/mcp`, {
      headers: { Authorization: `Bearer ${tok.access_token}` },
    });
    assert.equal(getMcp.status, 405);

    // Header mismatch (-32020)
    const badHeader = await mcpPost(
      { jsonrpc: "2.0", id: 1, method: "server/discover", params: { _meta: modernMeta } },
      { "MCP-Protocol-Version": "2026-07-28" }
    );
    assert.equal(badHeader.status, 400);
    assert.equal((await badHeader.json()).error.code, -32020);

    // Unsupported version (-32022)
    const badVer = await mcpPost(
      { jsonrpc: "2.0", id: 2, method: "server/discover", params: {} },
      { "MCP-Protocol-Version": "1999-01-01", "Mcp-Method": "server/discover" }
    );
    assert.equal(badVer.status, 400);
    const badVerBody = await badVer.json();
    assert.equal(badVerBody.error.code, -32022);
    assert.deepEqual(badVerBody.error.data.supported, ["2026-07-28", "2025-11-25"]);

    // server/discover
    const disc = await mcpPost(
      { jsonrpc: "2.0", id: 3, method: "server/discover", params: { _meta: modernMeta } },
      { "MCP-Protocol-Version": "2026-07-28", "Mcp-Method": "server/discover" }
    );
    assert.equal(disc.status, 200);
    const discBody = await disc.json();
    assert.equal(discBody.result.resultType, "complete");
    assert.deepEqual(discBody.result.supportedVersions, ["2026-07-28", "2025-11-25"]);

    // tools/list
    const listRes = await mcpPost(
      { jsonrpc: "2.0", id: 4, method: "tools/list", params: { _meta: modernMeta } },
      { "MCP-Protocol-Version": "2026-07-28", "Mcp-Method": "tools/list" }
    );
    assert.equal(listRes.status, 200);
    const listBody = await listRes.json();
    assert.equal(listBody.result.tools.length, 4);
    for (const t of listBody.result.tools) {
      assert.ok(t.inputSchema);
      assert.ok(t.outputSchema);
    }

    // memo_write + memo_search
    const writeRes = await mcpPost(
      {
        jsonrpc: "2.0",
        id: 5,
        method: "tools/call",
        params: { name: "memo_write", arguments: { text: "Secret note 7788" }, _meta: modernMeta },
      },
      { "MCP-Protocol-Version": "2026-07-28", "Mcp-Method": "tools/call", "Mcp-Name": "memo_write" }
    );
    const writeBody = await writeRes.json();
    assert.ok(writeBody.result.structuredContent.id);

    const searchRes = await mcpPost(
      {
        jsonrpc: "2.0",
        id: 6,
        method: "tools/call",
        params: { name: "memo_search", arguments: { query: "7788" }, _meta: modernMeta },
      },
      { "MCP-Protocol-Version": "2026-07-28", "Mcp-Method": "tools/call", "Mcp-Name": "memo_search" }
    );
    const searchBody = await searchRes.json();
    assert.equal(searchBody.result.structuredContent.notes.length, 1);
    assert.equal(searchBody.result.structuredContent.notes[0].text, "Secret note 7788");

    // upload + public download
    const upRes = await mcpPost(
      {
        jsonrpc: "2.0",
        id: 7,
        method: "tools/call",
        params: {
          name: "upload",
          arguments: { filename: "hello.txt", content: "Hello world!" },
          _meta: modernMeta,
        },
      },
      { "MCP-Protocol-Version": "2026-07-28", "Mcp-Method": "tools/call", "Mcp-Name": "upload" }
    );
    const upBody = await upRes.json();
    const fileUrl = upBody.result.structuredContent.url;
    assert.ok(fileUrl.startsWith(`${baseUrl}/files/`));
    const dlRes = await fetch(fileUrl);
    assert.equal(dlRes.status, 200);
    assert.equal(await dlRes.text(), "Hello world!");

    // transcribe
    const trRes = await mcpPost(
      {
        jsonrpc: "2.0",
        id: 8,
        method: "tools/call",
        params: {
          name: "transcribe",
          arguments: { url: `${fixtureUrl}/sample.wav` },
          _meta: modernMeta,
        },
      },
      { "MCP-Protocol-Version": "2026-07-28", "Mcp-Method": "tools/call", "Mcp-Name": "transcribe" }
    );
    const trBody = await trRes.json();
    assert.equal(trBody.result.structuredContent.segments.length, 2);
    assert.equal(trBody.result.structuredContent.segments[0].start, 0);

    // transcribe on an HTML web page -> helpful error naming the URL
    const htmlUrl = `${fixtureUrl}/login`;
    const trHtmlRes = await mcpPost(
      {
        jsonrpc: "2.0",
        id: 81,
        method: "tools/call",
        params: {
          name: "transcribe",
          arguments: { url: htmlUrl },
          _meta: modernMeta,
        },
      },
      { "MCP-Protocol-Version": "2026-07-28", "Mcp-Method": "tools/call", "Mcp-Name": "transcribe" }
    );
    const trHtmlBody = await trHtmlRes.json();
    assert.equal(trHtmlBody.result.isError, true);
    assert.ok(trHtmlBody.result.content[0].text.includes(htmlUrl));
    assert.match(trHtmlBody.result.content[0].text, /not an audio file/i);

    // 7. Legacy MCP 2025-11-25 initialize + notification + tools/list
    const initRes = await mcpPost({
      jsonrpc: "2.0",
      id: 9,
      method: "initialize",
      params: {
        protocolVersion: "2025-11-25",
        capabilities: {},
        clientInfo: { name: "LegacyClient", version: "1.0.0" },
      },
    });
    assert.equal(initRes.status, 200);
    assert.equal((await initRes.json()).result.protocolVersion, "2025-11-25");

    const notifRes = await mcpPost(
      { jsonrpc: "2.0", method: "notifications/initialized" },
      { "MCP-Protocol-Version": "2025-11-25" }
    );
    assert.equal(notifRes.status, 202);

    const legacyList = await mcpPost(
      { jsonrpc: "2.0", id: 10, method: "tools/list", params: {} },
      { "MCP-Protocol-Version": "2025-11-25" }
    );
    assert.equal(legacyList.status, 200);
    assert.equal((await legacyList.json()).result.tools.length, 4);
  } finally {
    await close(server);
    await close(fixtureServer);
    fs.rmSync(dataDir, { recursive: true, force: true });
  }
});
