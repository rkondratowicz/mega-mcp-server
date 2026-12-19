import { TOOL_DEFINITIONS } from "./tools.mjs";

const MODERN_VERSIONS = ["2026-07-28"];
const LEGACY_VERSIONS = ["2025-11-25", "2025-06-18", "2025-03-26"];
const ADVERTISED_VERSIONS = ["2026-07-28", "2025-11-25"];

const SERVER_INFO = {
  name: "mega-mcp-server",
  version: "1.0.0",
};

const SERVER_INSTRUCTIONS =
  "Remote MCP server providing memo_write, memo_search, upload, and transcribe tools. Every tool returns structuredContent matching its declared outputSchema.";

function decodeHeaderValue(val) {
  if (typeof val !== "string") return "";
  if (val.startsWith("=?base64?") && val.endsWith("?=")) {
    const inner = val.slice("=?base64?".length, -2);
    return Buffer.from(inner, "base64").toString("utf8");
  }
  return val;
}

function jsonRpcError(id, code, message, data) {
  const error = { code, message };
  if (data !== undefined) error.data = data;
  return {
    jsonrpc: "2.0",
    id: id ?? null,
    error,
  };
}

function jsonRpcResult(id, result) {
  return {
    jsonrpc: "2.0",
    id,
    result,
  };
}

export class McpHandler {
  constructor({ toolRunner }) {
    this.toolRunner = toolRunner;
  }

  async handlePost(req, body) {
    if (!body || typeof body !== "object" || Array.isArray(body) || body.jsonrpc !== "2.0" || typeof body.method !== "string") {
      return {
        status: 400,
        body: jsonRpcError(null, -32600, "Invalid JSON-RPC 2.0 request"),
      };
    }

    const { id, method, params = {} } = body;

    // Notifications (no id) -> 202 Accepted with empty body
    if (id === undefined) {
      return { status: 202, body: null };
    }

    // Legacy initialize handshake
    if (method === "initialize") {
      const requested = typeof params.protocolVersion === "string" ? params.protocolVersion : "2025-11-25";
      const negotiated = LEGACY_VERSIONS.includes(requested) ? requested : "2025-11-25";
      return {
        status: 200,
        body: jsonRpcResult(id, {
          protocolVersion: negotiated,
          capabilities: { tools: {} },
          serverInfo: SERVER_INFO,
          instructions: SERVER_INSTRUCTIONS,
        }),
      };
    }

    const headerVersion = req.headers["mcp-protocol-version"];
    const metaVersion = params?._meta?.["io.modelcontextprotocol/protocolVersion"];

    if (headerVersion && metaVersion && headerVersion !== metaVersion) {
      return {
        status: 400,
        body: jsonRpcError(
          id,
          -32020,
          `Header mismatch: MCP-Protocol-Version '${headerVersion}' does not match _meta protocolVersion '${metaVersion}'`
        ),
      };
    }

    const effectiveVersion = headerVersion || metaVersion || "2025-03-26";
    const isModern = MODERN_VERSIONS.includes(effectiveVersion);
    const isLegacy = LEGACY_VERSIONS.includes(effectiveVersion);

    if (!isModern && !isLegacy) {
      return {
        status: 400,
        body: jsonRpcError(id, -32022, "Unsupported protocol version", {
          supported: ADVERTISED_VERSIONS,
          requested: effectiveVersion,
        }),
      };
    }

    if (isModern) {
      if (!headerVersion) {
        return {
          status: 400,
          body: jsonRpcError(id, -32020, "Header mismatch: missing required MCP-Protocol-Version header"),
        };
      }
      const headerMethod = req.headers["mcp-method"];
      if (!headerMethod) {
        return {
          status: 400,
          body: jsonRpcError(id, -32020, "Header mismatch: missing required Mcp-Method header"),
        };
      }
      if (headerMethod !== method) {
        return {
          status: 400,
          body: jsonRpcError(
            id,
            -32020,
            `Header mismatch: Mcp-Method header value '${headerMethod}' does not match body method '${method}'`
          ),
        };
      }
      if (method === "tools/call" || method === "resources/read" || method === "prompts/get") {
        const expectedName = method === "resources/read" ? params?.uri : params?.name;
        const headerName = req.headers["mcp-name"];
        if (!headerName) {
          return {
            status: 400,
            body: jsonRpcError(id, -32020, "Header mismatch: missing required Mcp-Name header"),
          };
        }
        const decodedName = decodeHeaderValue(headerName);
        if (expectedName !== undefined && decodedName !== expectedName) {
          return {
            status: 400,
            body: jsonRpcError(
              id,
              -32020,
              `Header mismatch: Mcp-Name header value '${decodedName}' does not match body value '${expectedName}'`
            ),
          };
        }
      }
    }

    if (method === "server/discover") {
      return {
        status: 200,
        body: jsonRpcResult(id, {
          ...(isModern ? { resultType: "complete" } : {}),
          supportedVersions: ADVERTISED_VERSIONS,
          capabilities: { tools: {} },
          _meta: {
            "io.modelcontextprotocol/serverInfo": SERVER_INFO,
          },
          instructions: SERVER_INSTRUCTIONS,
        }),
      };
    }

    if (method === "ping") {
      return {
        status: 200,
        body: jsonRpcResult(id, isModern ? { resultType: "complete" } : {}),
      };
    }

    if (method === "tools/list") {
      return {
        status: 200,
        body: jsonRpcResult(id, {
          ...(isModern ? { resultType: "complete" } : {}),
          tools: TOOL_DEFINITIONS,
        }),
      };
    }

    if (method === "tools/call") {
      const toolName = params?.name;
      if (typeof toolName !== "string" || !toolName) {
        return {
          status: 200,
          body: jsonRpcError(id, -32602, "Invalid params: missing tool name"),
        };
      }
      const outcome = await this.toolRunner.run(toolName, params?.arguments ?? {}, req);
      if (outcome === null) {
        return {
          status: 200,
          body: jsonRpcError(id, -32602, `Unknown tool: ${toolName}`),
        };
      }
      if (outcome.isError) {
        return {
          status: 200,
          body: jsonRpcResult(id, {
            ...(isModern ? { resultType: "complete" } : {}),
            content: [{ type: "text", text: outcome.errorText }],
            isError: true,
          }),
        };
      }
      return {
        status: 200,
        body: jsonRpcResult(id, {
          ...(isModern ? { resultType: "complete" } : {}),
          content: [{ type: "text", text: JSON.stringify(outcome.structured) }],
          structuredContent: outcome.structured,
          isError: false,
        }),
      };
    }

    return {
      status: isModern ? 404 : 200,
      body: jsonRpcError(id, -32601, `Method not found: ${method}`),
    };
  }
}
