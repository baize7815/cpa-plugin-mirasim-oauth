# 如何上传 GitHub 并注册为 CPA 可搜索安装的插件

CLIProxyAPI（CPA）的插件商店读取机制（见 CPA 源码 `internal/pluginstore/registry.go` 与 `github.go`）有两条路径：**自定义源秒搜安装**（立即可用）和 **官方商店 PR 收录**（所有人可搜）。

---

## 第一步：上传到你的 GitHub 并自动发布 Release

CPA 插件商店要求 GitHub Release 必须包含以下精确命名的文件（已在本项目的 `.github/workflows/release.yml` 中全自动配好）：
- `mirasim_<版本号>_linux_amd64.zip`（内含 `mirasim.so`）
- `mirasim_<版本号>_linux_arm64.zip`（内含 `mirasim.so`）
- `mirasim_<版本号>_darwin_amd64.zip`（内含 `mirasim.dylib`）
- `mirasim_<版本号>_darwin_arm64.zip`（内含 `mirasim.dylib`）
- `mirasim_<版本号>_windows_amd64.zip`（内含 `mirasim.dll`）
- `mirasim_<版本号>_windows_arm64.zip`（内含 `mirasim.dll`）
- `checksums.txt`（所有 `.zip` 的 SHA-256 校验和）

### 操作命令：

1. 先把项目根目录 `registry.json` 里的 `YOUR_GITHUB_USERNAME` 替换成你的 GitHub 用户名（以及可选替换 `internal/cpa/plugin.go` 中的 `GitHubRepository`）。
2. 在 GitHub 新建一个 **Public 公开仓库**（例如 `cpa-plugin-mirasim-oauth`；如果是私有仓库，云端 CPA 需要在环境变量配置 `GITHUB_TOKEN` 才能拉取 Release）。
3. 推送代码并打 Tag 触发自动编译发版：

```bash
cd D:\webcodex\1203\cpa-plugin-mirasim-oauth
git init
git branch -M main
git add .
git commit -m "feat: initial release of cpa-plugin-mirasim-oauth"
git remote add origin https://github.com/baize7815/cpa-plugin-mirasim-oauth.git
git push -u origin main

# 推送 v0.1.0 标签，GitHub Actions 会自动编译 6 个平台并生成 Release + checksums.txt
git tag v0.1.0
git push origin v0.1.0
```

等约 2～3 分钟，GitHub 仓库的 **Releases** 页面就会自动出现 `v0.1.0` 和 6 个平台的 `.zip` + `checksums.txt`。

---

## 第二步（立即可用）：在你的云端 CPA 里直接搜索安装

不等官方合并 PR，你自己的云端 CPA 现在就能直接搜到并一键安装：

1. 打开云端 CPA 管理后台 → **插件商店（Plugin Store）** → **插件源管理（Sources）**（或在 `config.yaml` 配置 `plugin-store-sources`）：
2. 填入你仓库根目录的 Raw 地址：
   ```text
   https://raw.githubusercontent.com/baize7815/cpa-plugin-mirasim-oauth/main/registry.json
   ```
3. 刷新插件商店，直接搜索 **`mirasim`**，点击「安装」即可自动下载对应云端服务器架构（如 `linux_amd64`）的 `.so` 并完成校验部署！以后推送 `v0.1.1` 新标签，CPA 后台也会自动检测更新。

---

## 第三步（全网公开可搜）：提交 PR 到 CPA 官方插件商店

如果你想让所有 CPA 用户在默认官方源里直接搜到你的插件：

1. Fork 官方插件商店仓库：`https://github.com/router-for-me/CLIProxyAPI-Plugins-Store`
2. 编辑该仓库根目录下的 `registry.json`，在 `"plugins": [ ... ]` 数组末尾追加以下条目（替换 `baize7815`）：

```json
{
  "id": "mirasim",
  "name": "Mirasim OAuth",
  "description": "Connect Mirasim personal quota & multi-account pool to CLIProxyAPI via OAuth with built-in WASM signing, dynamic model roster, and quota monitoring.",
  "author": "baize7815",
  "version": "0.1.0",
  "repository": "https://github.com/baize7815/cpa-plugin-mirasim-oauth",
  "logo": "https://raw.githubusercontent.com/baize7815/cpa-plugin-mirasim-oauth/main/assets/icon.png",
  "license": "MIT",
  "auth_required": true,
  "tags": ["oauth", "mirasim", "claude", "gpt", "gemini", "quota"],
  "locales": {
    "zh-CN": {
      "name": "Mirasim OAuth",
      "description": "把 Mirasim 个人额度与多账号轮询池接入 CLIProxyAPI，内置 WASM 设备签名、云端网页回调登录、动态模型列表与多窗口额度监控。",
      "tags": ["Mirasim", "OAuth", "多账号轮询", "额度监控"]
    }
  }
}
```

3. 提交 Pull Request（可参考千问插件的 [PR #405](https://github.com/router-for-me/CLIProxyAPI-Plugins-Store/pull/405)）。官方合并后，全球所有 CPA 实例默认商店均可直接搜索 `Mirasim` 一键安装。
