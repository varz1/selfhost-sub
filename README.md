# selfhost-sub

Cloudflare Worker + D1 的文本文件托管：管理面板编辑，固定链接访问。

## 部署

1. Cloudflare → Workers & Pages → 导入此 Git 仓库（部署命令 `npx wrangler deploy`）。
2. Settings → Domains & Routes → Add → Custom Domain。
3. Zero Trust → Access → Applications 建两个应用：整个域名用邮箱 Allow 策略；路径 `raw/*` 用 Bypass / Everyone。
4. 把整站应用的 AUD 填到 `wrangler.toml` 的 `ACCESS_AUD`，`TEAM_DOMAIN` 填你的 Zero Trust 团队域名。

Worker 会校验 `Cf-Access-Jwt-Assertion`（签名、iss、aud、过期），没有有效 JWT 的请求，面板和 API 一律返回 403。D1 绑定写在 `wrangler.toml`。

## 本地运行

    npm install
    npm run dev

本地模拟 Access 登录：新建 `.dev.vars`（已被 git 忽略），写入下面一行，跳过 JWT 校验。不要把它用到线上。

    DEV_SKIP_ACCESS=1
