import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { assertPublicUrl } from "./oauth.mjs";

const execFileAsync = promisify(execFile);

const MAX_UPLOAD_BYTES = 10 * 1024 * 1024;
const MAX_AUDIO_BYTES = 25 * 1024 * 1024;

const EXT_TO_MIME = {
  ".txt": "text/plain; charset=utf-8",
  ".md": "text/markdown; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".csv": "text/csv; charset=utf-8",
  ".html": "text/html; charset=utf-8",
  ".htm": "text/html; charset=utf-8",
  ".xml": "application/xml; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".jpg": "image/jpeg",
  ".jpeg": "image/jpeg",
  ".gif": "image/gif",
  ".webp": "image/webp",
  ".pdf": "application/pdf",
  ".mp3": "audio/mpeg",
  ".wav": "audio/wav",
  ".m4a": "audio/mp4",
  ".ogg": "audio/ogg",
  ".webm": "audio/webm",
  ".mp4": "video/mp4",
};

function sanitizeFilename(raw) {
  const base = path.basename(String(raw || "file.bin"));
  const cleaned = base.replace(/[^a-zA-Z0-9._-]/g, "_").replace(/^\.+/, "");
  return cleaned.slice(0, 120) || "file.bin";
}

function guessMime(filename) {
  const ext = path.extname(filename).toLowerCase();
  return EXT_TO_MIME[ext] || "application/octet-stream";
}

export const TOOL_DEFINITIONS = [
  {
    name: "memo_write",
    title: "Write Memo",
    description: "Save a plain-text note on the server and return its unique id.",
    inputSchema: {
      type: "object",
      properties: {
        text: {
          type: "string",
          minLength: 1,
          description: "The text content of the note to save.",
        },
      },
      required: ["text"],
      additionalProperties: false,
    },
    outputSchema: {
      type: "object",
      properties: {
        id: {
          type: "string",
          description: "Unique identifier of the saved note.",
        },
      },
      required: ["id"],
      additionalProperties: false,
    },
  },
  {
    name: "memo_search",
    title: "Search Memos",
    description: "Search saved notes by query string (case-insensitive, newest first). Pass an empty string to list all notes.",
    inputSchema: {
      type: "object",
      properties: {
        query: {
          type: "string",
          description: "Search query to match against saved notes.",
        },
      },
      required: ["query"],
      additionalProperties: false,
    },
    outputSchema: {
      type: "object",
      properties: {
        notes: {
          type: "array",
          description: "Matching notes sorted newest first.",
          items: {
            type: "object",
            properties: {
              id: { type: "string" },
              text: { type: "string" },
              createdAt: { type: "string" },
            },
            required: ["id", "text"],
            additionalProperties: false,
          },
        },
      },
      required: ["notes"],
      additionalProperties: false,
    },
  },
  {
    name: "upload",
    title: "Upload File",
    description: "Store a file on this server and return a public URL anyone can open.",
    inputSchema: {
      type: "object",
      properties: {
        filename: {
          type: "string",
          minLength: 1,
          description: "Filename with extension, e.g. report.txt or photo.png.",
        },
        content: {
          type: "string",
          description: "File contents as UTF-8 text or base64-encoded bytes.",
        },
        encoding: {
          type: "string",
          enum: ["utf8", "base64"],
          default: "utf8",
          description: "Encoding of content: 'utf8' (default) or 'base64'.",
        },
        contentType: {
          type: "string",
          description: "Optional MIME type for the served file.",
        },
      },
      required: ["filename", "content"],
      additionalProperties: false,
    },
    outputSchema: {
      type: "object",
      properties: {
        url: {
          type: "string",
          format: "uri",
          description: "Public URL served by this server where anyone can open the uploaded file.",
        },
      },
      required: ["url"],
      additionalProperties: false,
    },
  },
  {
    name: "transcribe",
    title: "Transcribe Audio",
    description: "Download audio from an HTTP(S) URL and transcribe it into timestamped text segments (start in seconds).",
    inputSchema: {
      type: "object",
      properties: {
        url: {
          type: "string",
          format: "uri",
          description: "HTTP(S) URL of the audio file to transcribe.",
        },
      },
      required: ["url"],
      additionalProperties: false,
    },
    outputSchema: {
      type: "object",
      properties: {
        segments: {
          type: "array",
          description: "Timestamped transcript segments.",
          items: {
            type: "object",
            properties: {
              start: {
                type: "number",
                description: "Segment start time in seconds.",
              },
              end: {
                type: "number",
                description: "Segment end time in seconds.",
              },
              text: {
                type: "string",
                description: "Transcribed text for this segment.",
              },
            },
            required: ["start", "text"],
            additionalProperties: false,
          },
        },
      },
      required: ["segments"],
      additionalProperties: false,
    },
  },
];

function normalizeClockTimes(text) {
  return text
    .replace(/\b(at|by|from|until|before|after|around)\s+([01]?\d|2[0-3])\.([0-5]\d)\b/gi, "$1 $2:$3")
    .replace(/\b(at|by|from|until|before|after|around)\s+([1-9]|1[0-2])([0-5]\d)\b/gi, "$1 $2:$3");
}

export async function defaultWhisperTranscribe(audioBuffer, { whisperBin, whisperModel }) {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "mcp-transcribe-"));
  const inFile = path.join(tmpDir, "input.audio");
  const wavFile = path.join(tmpDir, "input.wav");
  const outPrefix = path.join(tmpDir, "out");
  try {
    fs.writeFileSync(inFile, audioBuffer);
    await execFileAsync("ffmpeg", [
      "-y",
      "-i",
      inFile,
      "-ar",
      "16000",
      "-ac",
      "1",
      "-c:a",
      "pcm_s16le",
      wavFile,
    ], { timeout: 60_000 });

    await execFileAsync(whisperBin, [
      "-m",
      whisperModel,
      "-f",
      wavFile,
      "-oj",
      "-of",
      outPrefix,
      "-bo",
      "1",
      "-bs",
      "1",
      "-t",
      String(Math.max(1, Math.min(2, os.cpus().length))),
    ], { timeout: 120_000 });

    const jsonPath = `${outPrefix}.json`;
    const parsed = JSON.parse(fs.readFileSync(jsonPath, "utf8"));
    const list = Array.isArray(parsed.transcription) ? parsed.transcription : [];
    const segments = list
      .map((item) => {
        const startMs = item?.offsets?.from ?? 0;
        const endMs = item?.offsets?.to ?? startMs;
        const text = normalizeClockTimes(String(item?.text ?? "").trim());
        return {
          start: Math.round((startMs / 1000) * 100) / 100,
          end: Math.round((endMs / 1000) * 100) / 100,
          text,
        };
      })
      .filter((s) => s.text.length > 0);
    return { segments };
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

export class ToolRunner {
  constructor({
    store,
    getBaseUrl,
    whisperBin = process.env.WHISPER_BIN || "/usr/local/bin/whisper-cli",
    whisperModel = process.env.WHISPER_MODEL || "/app/models/ggml-tiny.en-q5_1.bin",
    transcribeImpl = null,
    fetchImpl = fetch,
    allowPrivateAudio = false,
  }) {
    this.store = store;
    this.getBaseUrl = getBaseUrl;
    this.whisperBin = whisperBin;
    this.whisperModel = whisperModel;
    this.transcribeImpl = transcribeImpl;
    this.fetchImpl = fetchImpl;
    this.allowPrivateAudio = allowPrivateAudio;
  }

  async run(name, args, req) {
    if (!args || typeof args !== "object" || Array.isArray(args)) {
      return { isError: true, errorText: "Tool arguments must be a JSON object." };
    }
    const baseUrl = this.getBaseUrl(req);

    if (name === "memo_write") {
      if (typeof args.text !== "string" || args.text.length === 0) {
        return { isError: true, errorText: "memo_write requires a non-empty string 'text'." };
      }
      const id = `memo_${crypto.randomBytes(8).toString("hex")}`;
      this.store.addMemo({ id, text: args.text, createdAt: new Date().toISOString() });
      return { isError: false, structured: { id } };
    }

    if (name === "memo_search") {
      if (typeof args.query !== "string") {
        return { isError: true, errorText: "memo_search requires a string 'query'." };
      }
      const notes = this.store.searchMemos(args.query).map((m) => ({
        id: m.id,
        text: m.text,
        createdAt: m.createdAt,
      }));
      return { isError: false, structured: { notes } };
    }

    if (name === "upload") {
      if (typeof args.filename !== "string" || !args.filename.trim()) {
        return { isError: true, errorText: "upload requires a non-empty string 'filename'." };
      }
      if (typeof args.content !== "string") {
        return { isError: true, errorText: "upload requires a string 'content'." };
      }
      const encoding = args.encoding || "utf8";
      if (encoding !== "utf8" && encoding !== "base64") {
        return { isError: true, errorText: "upload 'encoding' must be 'utf8' or 'base64'." };
      }
      const buf = Buffer.from(args.content, encoding);
      if (buf.length > MAX_UPLOAD_BYTES) {
        return { isError: true, errorText: `File exceeds maximum size of ${MAX_UPLOAD_BYTES} bytes.` };
      }
      const safeName = sanitizeFilename(args.filename);
      const id = crypto.randomBytes(12).toString("hex");
      const contentType =
        typeof args.contentType === "string" && args.contentType.trim()
          ? args.contentType.trim()
          : guessMime(safeName);
      this.store.saveUpload(id, safeName, buf, contentType);
      const url = `${baseUrl}/files/${id}/${encodeURIComponent(safeName)}`;
      return { isError: false, structured: { url } };
    }

    if (name === "transcribe") {
      if (typeof args.url !== "string" || !args.url.trim()) {
        return { isError: true, errorText: "transcribe requires a non-empty string 'url' pointing to an audio file." };
      }
      const rawUrl = args.url.trim();
      let parsed;
      try {
        parsed = await assertPublicUrl(rawUrl, {
          allowOrigins: [new URL(baseUrl).origin],
          allowPrivate: this.allowPrivateAudio,
        });
      } catch (err) {
        return { isError: true, errorText: `Cannot transcribe ${rawUrl}: ${err.message}.` };
      }

      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 30_000);
      let audioBuf;
      let contentType = "";
      try {
        const res = await this.fetchImpl(parsed.toString(), { signal: controller.signal });
        contentType = (res.headers.get("content-type") || "").split(";")[0].trim().toLowerCase();
        if (!res.ok) {
          return {
            isError: true,
            errorText: `Cannot transcribe ${rawUrl}: server returned HTTP ${res.status} instead of an audio file.`,
          };
        }
        if (
          contentType.startsWith("text/") ||
          contentType === "application/xhtml+xml" ||
          contentType === "application/json" ||
          contentType === "application/xml" ||
          contentType.startsWith("image/")
        ) {
          return {
            isError: true,
            errorText: `Cannot transcribe ${rawUrl}: URL returned ${contentType} (a web page or non-audio content), not an audio file.`,
          };
        }
        const ab = await res.arrayBuffer();
        if (ab.byteLength === 0) {
          return { isError: true, errorText: `Cannot transcribe ${rawUrl}: the response body was empty.` };
        }
        if (ab.byteLength > MAX_AUDIO_BYTES) {
          return {
            isError: true,
            errorText: `Cannot transcribe ${rawUrl}: file exceeds maximum size of ${MAX_AUDIO_BYTES} bytes.`,
          };
        }
        audioBuf = Buffer.from(ab);
        // Sniff HTML/JSON even if content-type was missing or octet-stream
        const head = audioBuf.subarray(0, 128).toString("utf8").trimStart().toLowerCase();
        if (head.startsWith("<!doctype html") || head.startsWith("<html") || head.startsWith("<?xml")) {
          return {
            isError: true,
            errorText: `Cannot transcribe ${rawUrl}: URL returned HTML markup (a web page), not an audio file.`,
          };
        }
      } catch (err) {
        return { isError: true, errorText: `Cannot transcribe ${rawUrl}: failed to download audio (${err.message}).` };
      } finally {
        clearTimeout(timer);
      }

      try {
        const result = this.transcribeImpl
          ? await this.transcribeImpl(audioBuf, parsed.toString())
          : await defaultWhisperTranscribe(audioBuf, {
              whisperBin: this.whisperBin,
              whisperModel: this.whisperModel,
            });
        const segments = Array.isArray(result?.segments) ? result.segments : [];
        return { isError: false, structured: { segments } };
      } catch {
        return {
          isError: true,
          errorText: `Cannot transcribe ${rawUrl}: the downloaded file (Content-Type: ${contentType || "unknown"}) could not be decoded as valid audio.`,
        };
      }
    }

    return null;
  }
}
