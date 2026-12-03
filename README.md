<p align="center">
  <img src="assets/logo.png" width="96" height="96" alt="Mirasim OAuth logo">
</p>

<h1 align="center">Mirasim OAuth for CLIProxyAPI</h1>

<p align="center">
  把 <b>Mirasim 个人额度与多账号池</b> 原生接入 <a href="https://github.com/router-for-me/CLIProxyAPI">CLIProxyAPI</a>（无需安装客户端，完美支持云端 Linux 服务器部署）
</p>

## 核心特性

| 能力 | 说明 |
| --- | --- |
| **云端多账号网页登录** | 支持 CPA 原生「粘贴回调链接」+ 插件面板一键授权/导入；**每个账号自动生成并持久化独立的 Ed25519 设备身份**，互不抢占设备槽位，由 CPA 自动轮询负载均衡 |
| **纯 Go 标准库 Ed25519 签名** | 基于 Go 标准库 `crypto/ed25519` 实现 `mrs-sig-v2` 设备签名，零第三方依赖，跨平台编译单文件 `.so` / `.dll` / `.dylib` |
| **动态模型与多协议桥接** | 自动拉取 `/v1/model-roster` 花名册，内置 OpenAI `chat-completions` ↔ Anthropic `/v1/messages` 与 OpenAI `/v1/responses` 流式转换（支持工具调用与推理内容 `reasoning_content`） |
| **真实窗口额度监控** | 对接 `/v1/limits`，在 CPA 后台实时展示各窗口（5h / 周度等）剩余百分比与重置时间；遇到 `429` 自动携带 `Retry-After` 触发 CPA 切号 |
| **管理面板** | `/v0/resource/plugins/mirasim/panel` 可视化查看账号池额度、发起云端网页登录或直接导入 `~/.mirasim/config.json` / `refresh_token` |

> [!WARNING]
> 本项目仅供学习与技术交流。请仅使用你自己合法拥有的账号并遵守 Mirasim 服务条款。

---

## 云端服务器部署与多账号登录指南

### 方式一：通过插件商店一键安装（推荐）

参见 [docs/STORE_REGISTRATION.md](docs/STORE_REGISTRATION.md)：
- 将本仓库推送到你的 GitHub 并打上 `v0.1.0` 标签，GitHub Actions 会自动构建全平台（`linux/amd64`、`linux/arm64`、`darwin/*`、`windows/*`）压缩包与 `checksums.txt`。
- **立即可用（无需等官方审核）**：把你仓库里的 `https://raw.githubusercontent.com/baize7815/cpa-plugin-mirasim-oauth/main/registry.json` 添加到云端 CPA 的「插件商店 → 自定义插件源」，即可直接搜索 `mirasim` 一键安装！
- **上架官方商店**：向 `router-for-me/CLIProxyAPI-Plugins-Store` 提交 PR 合并该条目，所有 CPA 用户均可直接搜索安装。

### 方式二：配置启用

在 `config.yaml` 中启用：

```yaml
plugins:
  enabled: true
  configs:
    mirasim:
      enabled: true
      model_prefix: "mirasim"       # 默认前缀 mirasim/，避免与内置 claude/gpt 渠道冲突
      client_version: "0.0.857"     # 上报 x-mirasim-client 版本号
```

### 云端添加多个 Mirasim 账号（自动轮询）

因为云端服务器没有本地桌面浏览器，插件专门做了**双通道云端登录支持**：

1. **CPA 原生授权弹窗（推荐）**：
   - 进入 CPA 管理后台 → 插件 / 账号授权 → 选择 `Mirasim` 点击「添加账号」。
   - 在你自己电脑的浏览器打开生成的 `https://mirasim.ai/signin/app?...` 链接完成登录。
   - 登录后浏览器会跳转到 `http://127.0.0.1:xxxxx/callback/...?code=...&state=...`（本地显示无法访问属于正常现象）。
   - **复制浏览器地址栏这串完整的 `http://127.0.0.1:...` 链接**，粘贴回 CPA 弹窗的「回调链接（Callback URL）」输入框提交即可！
   - 重复以上步骤添加第 2、第 3 个账号：每个账号都会保存为独立的 `mirasim-<uid>.json`（各自拥有独立的 `device_id` 与 `device_private_key`），CPA 调度器会自动在多个账号间轮询，某个号触发 429 限流时自动冷却并切换到下一个号。

2. **Mirasim 插件管理面板（支持直接导入配置 / Token）**：
   - 打开插件卡片上的「Mirasim」面板按钮（`/v0/resource/plugins/mirasim/panel`）。
   - 可直接在面板内点「生成网页登录链接 → 粘贴回调链接」，或者展开导入框直接粘贴本机 `~/.mirasim/config.json` 全文（自动复用本机 `device.privateKey`，零新增设备占用）或 `refresh_token`。

---

## 本地构建与测试

```bash
# 运行单元测试（含 WASM 黄金签名向量与协议转换测试）
go test -v ./...

# 编译当前平台动态库（需 CGO / gcc）
CGO_ENABLED=1 go build -buildmode=c-shared -trimpath -ldflags "-s -w" -o bin/mirasim.dll ./cmd/mirasim-plugin
```
