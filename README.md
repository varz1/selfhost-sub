# selfhost-sub

Cloudflare Worker + D1 的文本文件托管：管理面板编辑，固定链接访问。

## 部署

1. Cloudflare → Workers & Pages → 导入此 Git 仓库（部署命令 `npx wrangler deploy`）。
2. Settings → Domains & Routes → Add → Custom Domain。
3. Zero Trust → Access → Applications 建两个应用：整个域名用邮箱 Allow 策略；路径 `raw/*` 用 Bypass / Everyone。

没有通过 Access 的请求，面板和 API 一律返回 403。D1 绑定写在 `wrangler.toml`。

## 本地运行

    npm install
    npm run dev

本地模拟 Access 登录：在 `wrangler.toml` 临时加入下面几行（不要提交）。

    [access.dev]
    aud = "local"

    [access.dev.identity]
    email = "me@example.com"
