// 文本文件托管：管理面板 + 固定链接。
// 需要：D1 绑定名 DB；Secret 变量 ADMIN_PASSWORD（用户名固定为 admin）。

const MAX_BYTES = 1_000_000;
const NAME_RE = /^(?!\.)[\p{L}\p{N}._ -]{1,100}$/u;
const NO_CACHE = { "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" };

export default {
  async fetch(request, env) {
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

    // 以下全部需要登录
    if (!env.ADMIN_PASSWORD) return text("请先设置 Secret：ADMIN_PASSWORD", 500);
    if (!(await authorized(request, env.ADMIN_PASSWORD))) {
      return new Response("Unauthorized", {
        status: 401,
        headers: { "WWW-Authenticate": 'Basic realm="files", charset="UTF-8"', ...NO_CACHE },
      });
    }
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

async function init(env) {
  await env.DB.prepare(
    "CREATE TABLE IF NOT EXISTS files (name TEXT PRIMARY KEY, content TEXT NOT NULL, token TEXT NOT NULL, updated_at INTEGER NOT NULL)"
  ).run();
}

async function authorized(request, password) {
  const header = request.headers.get("Authorization") || "";
  if (!header.startsWith("Basic ")) return false;
  let given;
  try {
    given = new TextDecoder().decode(Uint8Array.from(atob(header.slice(6)), (c) => c.charCodeAt(0)));
  } catch { return false; }
  const hash = (s) => crypto.subtle.digest("SHA-256", new TextEncoder().encode(s));
  const [a, b] = (await Promise.all([hash(given), hash("admin:" + password)])).map((x) => new Uint8Array(x));
  return a.reduce((diff, v, i) => diff | (v ^ b[i]), 0) === 0;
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
