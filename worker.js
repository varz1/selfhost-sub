// 文本文件托管：管理面板 + 固定链接。
// 需要：D1 绑定名 DB；变量 TEAM_DOMAIN、ACCESS_AUD（见 wrangler.toml）；
// 面板由 Cloudflare Access (Zero Trust) 保护，Worker 会再校验 Access 签发的 JWT。

const MAX_BYTES = 1_000_000;
const NAME_RE = /^(?!\.)[\p{L}\p{N}._ -]{1,100}$/u;
const NO_CACHE = { "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" };

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const parts = url.pathname.split("/").filter(Boolean);

    // 公开只读链接：/raw/<token>/<文件名>
    if (parts[0] === "raw" && parts.length === 3 && (request.method === "GET" || request.method === "HEAD")) {
      await init(env);
      let name;
      try { name = decodeURIComponent(parts[2]); } catch { return text("Not found", 404); }
      const row = await env.DB.prepare("SELECT content FROM files WHERE name = ? AND token = ?")
        .bind(name, parts[1]).first();
      return row ? text(row.content, 200) : text("Not found", 404);
    }

    // 以下全部需要通过 Cloudflare Access；没经过 Access 的请求一律拒绝
    if (!(await verifyAccess(request, env))) return text("需要通过 Cloudflare Access 访问", 403);
    // 拒绝跨站发起的写操作
    const origin = request.headers.get("Origin");
    if (request.method !== "GET" && origin && origin !== url.origin) return text("Forbidden", 403);

    if (url.pathname === "/" && request.method === "GET") {
      return new Response(PAGE, {
        headers: { "Content-Type": "text/html; charset=utf-8", "X-Frame-Options": "DENY", ...NO_CACHE },
      });
    }
    if (parts[0] !== "api" || parts[1] !== "files") return text("Not found", 404);
    await init(env);

    if (parts.length === 2 && request.method === "GET") {
      const { results } = await env.DB.prepare(
        "SELECT name, token, updated_at FROM files ORDER BY updated_at DESC").all();
      return json(results);
    }
    if (parts.length < 3) return text("Not found", 404);

    let name;
    try { name = decodeURIComponent(parts[2]); } catch { return text("文件名无效", 400); }
    if (!NAME_RE.test(name)) return text("文件名只能用文字、数字、空格和 . _ -", 400);

    if (parts.length === 4 && parts[3] === "reset" && request.method === "POST") {
      const token = newToken();
      const r = await env.DB.prepare("UPDATE files SET token = ? WHERE name = ?").bind(token, name).run();
      return r.meta.changes ? json({ token }) : text("文件不存在", 404);
    }
    if (parts.length !== 3) return text("Not found", 404);

    if (request.method === "GET") {
      const row = await env.DB.prepare("SELECT name, token, content FROM files WHERE name = ?").bind(name).first();
      return row ? json(row) : text("文件不存在", 404);
    }
    if (request.method === "PUT") {
      const content = await request.text();
      if (new TextEncoder().encode(content).length > MAX_BYTES) return text("文件超过 1 MB", 413);
      // 新文件生成 token；更新已有文件时 token 不变，所以链接不变
      const create = request.headers.get("If-None-Match") === "*";
      const sql = "INSERT INTO files (name, content, token, updated_at) VALUES (?1, ?2, ?3, ?4) " +
        (create ? "ON CONFLICT(name) DO NOTHING"
                : "ON CONFLICT(name) DO UPDATE SET content = ?2, updated_at = ?4");
      const r = await env.DB.prepare(sql).bind(name, content, newToken(), Date.now()).run();
      if (!r.meta.changes) return text("同名文件已存在", 409);
      const row = await env.DB.prepare("SELECT token FROM files WHERE name = ?").bind(name).first();
      return json(row);
    }
    if (request.method === "DELETE") {
      await env.DB.prepare("DELETE FROM files WHERE name = ?").bind(name).run();
      return json({ ok: true });
    }
    return text("Method not allowed", 405);
  },
};

// 校验 Access 注入的 Cf-Access-Jwt-Assertion：RS256 签名、iss、aud、exp/nbf。
// 本地调试：在 .dev.vars 写 DEV_SKIP_ACCESS=1 跳过（不要部署到线上）。
let certCache = { at: 0, keys: [] };

async function accessKeys(env) {
  if (Date.now() - certCache.at < 3600_000 && certCache.keys.length) return certCache.keys;
  const res = await fetch(`https://${env.TEAM_DOMAIN}/cdn-cgi/access/certs`);
  if (!res.ok) throw new Error("certs " + res.status);
  certCache = { at: Date.now(), keys: (await res.json()).keys || [] };
  return certCache.keys;
}

const b64 = (s) => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));

async function verifyAccess(request, env) {
  if (env.DEV_SKIP_ACCESS === "1") return true;
  if (!env.TEAM_DOMAIN || !env.ACCESS_AUD) return false;
  const jwt = request.headers.get("Cf-Access-Jwt-Assertion");
  const seg = jwt && jwt.split(".");
  if (!seg || seg.length !== 3) return false;
  try {
    const header = JSON.parse(new TextDecoder().decode(b64(seg[0])));
    const payload = JSON.parse(new TextDecoder().decode(b64(seg[1])));
    if (header.alg !== "RS256") return false;
    let jwk = (await accessKeys(env)).find((k) => k.kid === header.kid);
    if (!jwk) { certCache.at = 0; jwk = (await accessKeys(env)).find((k) => k.kid === header.kid); }
    if (!jwk) return false;
    const key = await crypto.subtle.importKey("jwk", jwk, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"]);
    const ok = await crypto.subtle.verify("RSASSA-PKCS1-v1_5", key, b64(seg[2]), new TextEncoder().encode(seg[0] + "." + seg[1]));
    if (!ok) return false;
    const now = Date.now() / 1000;
    const aud = [].concat(payload.aud || []);
    return payload.iss === `https://${env.TEAM_DOMAIN}` && aud.includes(env.ACCESS_AUD) &&
      payload.exp > now && (!payload.nbf || payload.nbf <= now + 30);
  } catch {
    return false;
  }
}

async function init(env) {
  await env.DB.prepare(
    "CREATE TABLE IF NOT EXISTS files (name TEXT PRIMARY KEY, content TEXT NOT NULL, token TEXT NOT NULL, updated_at INTEGER NOT NULL)"
  ).run();
}

function newToken() {
  return [...crypto.getRandomValues(new Uint8Array(16))].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function text(body, status) {
  return new Response(body, { status, headers: { "Content-Type": "text/plain; charset=utf-8", ...NO_CACHE } });
}

function json(data) {
  return new Response(JSON.stringify(data), { headers: { "Content-Type": "application/json", ...NO_CACHE } });
}

const PAGE = `<!doctype html>
<html lang="zh-CN">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>文件</title>
<style>
  :root { color-scheme: light dark; }
  body { font: 15px/1.5 system-ui, sans-serif; max-width: 900px; margin: 0 auto; padding: 16px; }
  button, input { font: inherit; padding: 6px 12px; }
  .bar { display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 12px; align-items: center; }
  ul { list-style: none; padding: 0; }
  li { display: flex; justify-content: space-between; gap: 12px; padding: 10px 0; border-bottom: 1px solid #8884; }
  li a { overflow-wrap: anywhere; }
  textarea { width: 100%; height: 65vh; box-sizing: border-box; font: 13px/1.5 ui-monospace, monospace; }
  input#link { width: 100%; box-sizing: border-box; margin-bottom: 8px; }
  #msg { min-height: 1.5em; }
</style>
<div id="list">
  <div class="bar"><button id="new">新建文件</button></div>
  <ul id="files"></ul>
</div>
<div id="editor" hidden>
  <div class="bar">
    <button id="back">返回</button>
    <strong id="title"></strong>
    <button id="save">保存</button>
    <button id="copy">复制内容</button>
    <button id="copylink">复制链接</button>
    <button id="reset">更换链接</button>
    <button id="del">删除</button>
  </div>
  <input id="link" readonly>
  <textarea id="content" spellcheck="false"></textarea>
</div>
<div id="msg" role="status"></div>
<script>
const $ = (id) => document.getElementById(id);
let current = null, saved = "";

const path = (name) => "/api/files/" + encodeURIComponent(name);
const linkFor = (f) => location.origin + "/raw/" + f.token + "/" + encodeURIComponent(f.name);
const say = (s) => { $("msg").textContent = s; };
const dirty = () => current && $("content").value !== saved;

async function api(url, options) {
  const res = await fetch(url, options);
  if (!res.ok) { const m = await res.text(); say(m); throw new Error(m); }
  return res.json();
}

async function showList() {
  current = null;
  $("editor").hidden = true; $("list").hidden = false;
  const files = await api("/api/files");
  $("files").replaceChildren(...files.map((f) => {
    const li = document.createElement("li"), a = document.createElement("a"), t = document.createElement("small");
    a.href = "#"; a.textContent = f.name;
    a.onclick = (e) => { e.preventDefault(); open(f.name); };
    t.textContent = new Date(f.updated_at).toLocaleString();
    li.append(a, t);
    return li;
  }));
  if (!files.length) say("还没有文件");
}

function show(f) {
  current = f; saved = f.content;
  $("list").hidden = true; $("editor").hidden = false;
  $("title").textContent = f.name;
  $("content").value = f.content;
  saved = $("content").value;
  $("link").value = linkFor(f);
}

async function open(name) { say(""); show(await api(path(name))); }

$("new").onclick = async () => {
  const name = (prompt("文件名（例如 surge.conf）") || "").trim();
  if (!name) return;
  const { token } = await api(path(name), { method: "PUT", body: "", headers: { "If-None-Match": "*" } });
  say("已创建");
  show({ name, token, content: "" });
};

async function save() {
  const content = $("content").value;
  say("保存中…");
  await api(path(current.name), { method: "PUT", body: content });
  saved = content;
  say("已保存 " + new Date().toLocaleTimeString());
}
$("save").onclick = save;

async function copy(value, label) {
  try { await navigator.clipboard.writeText(value); say("已复制" + label); }
  catch { say("复制失败，请手动选择复制"); }
}
$("copy").onclick = () => copy($("content").value, "内容");
$("copylink").onclick = () => copy($("link").value, "链接");

$("reset").onclick = async () => {
  if (!confirm("更换后旧链接立即失效，继续？")) return;
  const { token } = await api(path(current.name) + "/reset", { method: "POST" });
  current.token = token;
  $("link").value = linkFor(current);
  say("链接已更换");
};

$("del").onclick = async () => {
  if (!confirm("删除 " + current.name + "？无法恢复")) return;
  await api(path(current.name), { method: "DELETE" });
  say("已删除");
  showList();
};

$("back").onclick = () => { if (!dirty() || confirm("有未保存的修改，放弃？")) { say(""); showList(); } };

addEventListener("keydown", (e) => {
  if ((e.metaKey || e.ctrlKey) && e.key === "s" && current) { e.preventDefault(); save(); }
});
addEventListener("beforeunload", (e) => { if (dirty()) e.preventDefault(); });

showList();
</script>
</html>`;
