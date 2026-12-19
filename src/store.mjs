import fs from "node:fs";
import path from "node:path";

export class FileStore {
  constructor(dataDir) {
    this.dataDir = dataDir;
    this.memosPath = path.join(dataDir, "memos.json");
    this.oauthPath = path.join(dataDir, "oauth.json");
    this.uploadsDir = path.join(dataDir, "uploads");
    fs.mkdirSync(this.uploadsDir, { recursive: true });
    this.memos = this._readJson(this.memosPath, []);
    this.oauth = this._readJson(this.oauthPath, {
      clients: {},
      codes: {},
      tokens: {},
      refreshTokens: {},
    });
  }

  _readJson(filePath, fallback) {
    try {
      if (!fs.existsSync(filePath)) return structuredClone(fallback);
      return JSON.parse(fs.readFileSync(filePath, "utf8"));
    } catch {
      return structuredClone(fallback);
    }
  }

  _writeJson(filePath, data) {
    const tmp = `${filePath}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(data, null, 2), "utf8");
    fs.renameSync(tmp, filePath);
  }

  saveMemos() {
    this._writeJson(this.memosPath, this.memos);
  }

  saveOAuth() {
    this._writeJson(this.oauthPath, this.oauth);
  }

  addMemo(memo) {
    this.memos.push(memo);
    this.saveMemos();
    return memo;
  }

  searchMemos(query) {
    const q = (query ?? "").trim().toLowerCase();
    const sorted = [...this.memos].reverse();
    if (!q || q === "*") return sorted;
    const tokens = q.split(/\s+/).filter(Boolean);
    return sorted.filter((m) => {
      const hay = (m.text || "").toLowerCase();
      return hay.includes(q) || tokens.every((t) => hay.includes(t));
    });
  }

  saveUpload(id, safeFilename, buffer, contentType) {
    const dir = path.join(this.uploadsDir, id);
    fs.mkdirSync(dir, { recursive: true });
    fs.writeFileSync(path.join(dir, safeFilename), buffer);
    this._writeJson(path.join(dir, "meta.json"), {
      id,
      filename: safeFilename,
      contentType,
      bytes: buffer.length,
      createdAt: new Date().toISOString(),
    });
  }

  getUpload(id, filename) {
    if (!/^[a-f0-9_-]{8,64}$/i.test(id)) return null;
    const safeName = path.basename(filename);
    const dir = path.join(this.uploadsDir, id);
    const metaPath = path.join(dir, "meta.json");
    const filePath = path.join(dir, safeName);
    if (!fs.existsSync(metaPath) || !fs.existsSync(filePath)) return null;
    const meta = this._readJson(metaPath, null);
    if (!meta || meta.filename !== safeName) return null;
    return { meta, filePath };
  }
}
