# selfhost-sub

Cloudflare Worker + D1 的文本文件托管：管理面板编辑，固定链接访问。

## 部署

1. Cloudflare → Workers & Pages → 导入此 Git 仓库（部署命令 `npx wrangler deploy`）。
2. Worker → Settings → Variables and Secrets → 添加 Secret `ADMIN_PASSWORD`。
3. Settings → Domains & Routes → Add → Custom Domain。

登录用户名 `admin`。D1 绑定写在 `wrangler.toml`，无需在后台手动添加。

## 本地运行

    npm install
    echo 'ADMIN_PASSWORD=test' > .dev.vars
    npm run dev
