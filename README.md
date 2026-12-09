<div align="center">

# SOMCP

**在 Android 上查看原生二进制，也可以用 MCP 把分析结果接入自己的工具。**

针对自己开发或获准分析的 `.so` 与 APK。不需要在手机上另外安装 Python。

<a href="https://github.com/bilieebiliee1-design/SOMCP/releases/latest"><img src="https://img.shields.io/github/v/release/bilieebiliee1-design/SOMCP?display_name=tag" alt="最新正式发布"></a>
<a href="https://github.com/bilieebiliee1-design/SOMCP/releases"><img src="https://img.shields.io/github/downloads/bilieebiliee1-design/SOMCP/total" alt="GitHub Releases 总下载次数"></a>
<a href="LICENSE"><img src="https://img.shields.io/github/license/bilieebiliee1-design/SOMCP" alt="AGPL-3.0 许可证"></a>
<a href="https://github.com/bilieebiliee1-design/SOMCP/actions/workflows/test-v11.yml"><img src="https://github.com/bilieebiliee1-design/SOMCP/actions/workflows/test-v11.yml/badge.svg?branch=main" alt="main 分支 Test v11 状态"></a>

<a href="https://github.com/bilieebiliee1-design/SOMCP/stargazers"><img src="https://img.shields.io/github/stars/bilieebiliee1-design/SOMCP?style=flat&amp;logo=github" alt="GitHub Stars"></a>
<a href="https://github.com/bilieebiliee1-design/SOMCP/forks"><img src="https://img.shields.io/github/forks/bilieebiliee1-design/SOMCP?style=flat&amp;logo=github" alt="GitHub Forks"></a>
<img src="https://img.shields.io/badge/Android-8.0%2B-3DDC84?logo=android&amp;logoColor=white" alt="Android 8.0 及以上">
<img src="https://img.shields.io/badge/MCP-Streamable%20HTTP-6655DD" alt="MCP Streamable HTTP">

**[下载 APK](https://github.com/bilieebiliee1-design/SOMCP/releases/latest) · [快速开始](#快速开始) · [从源码构建](#从源码构建) · [反馈问题](https://github.com/bilieebiliee1-design/SOMCP/issues) · [Star 趋势](#star-history)**

</div>

## 能做什么

| 场景 | 支持内容 |
| --- | --- |
| 查看原生库 | 从独立 `.so` 或 APK 的原生库中查看 ELF 头、节区、符号、架构和依赖信息 |
| 阅读代码结构 | 使用 Rizin 查看反汇编、函数、交叉引用和控制流；实际可用功能取决于设备上的原生后端 |
| 核对分析结果 | 在 Android 工作区中查看结果；按需生成报告，支持文件导出和校验 |
| 接入其他工具 | Android 前台服务通过 MCP Streamable HTTP 提供工具列表和结构化结果，访问令牌默认开启 |
| 检查 Flutter 构建 | 使用可选的 Blutter 后端检查兼容的 Flutter AOT 文件；请先核对 [Blutter 兼容范围](docs/blutter-backend.md) |

SOMCP 用 Kotlin、Jetpack Compose 与 Material 3 构建界面。Ktor 负责 MCP 服务，Rizin 与 LIEF 提供原生分析能力。**界面能启动不代表所有原生后端都可用**，请以应用显示的后端状态为准。

## 快速开始

1. 从 [最新正式发布](https://github.com/bilieebiliee1-design/SOMCP/releases/latest) 下载与你设备匹配的 APK。大多数现代 Android 手机用 `arm64-v8a`；不确定可选 `universal`，但通用包不会增加设备不支持的功能。
2. 在发布附件中找到 `SHA256SUMS`，比较所下载 APK 的 SHA-256。已有安装时优先使用**同签名原地升级**。不要为了升级先卸载旧版；卸载可能删除应用专属目录里的报告、审计记录和设置。
3. 打开应用，在分析页通过系统文件选择器授权一个专用目录。用自己的样本先查看 ELF 概览，确认架构、节区和后端状态符合预期。
4. 只有需要从 MCP 客户端使用时，再开启服务。首次测试优先将监听地址设为 `127.0.0.1`，保留令牌认证；在应用中核对实际端口和后端状态。

| 项目 | 说明 |
| --- | --- |
| 最低系统 | Android 8.0（API 26） |
| 应用包名 | `com.soreverse.mcp` |
| MCP 路径 | `/mcp`，Streamable HTTP；默认端口 `8000` |
| 设备架构 | 正式发布提供多个 ABI 与通用 APK；部分可选后端仅支持特定的 64 位 ABI |
| 更新来源 | 应用以 GitHub 正式 Releases 为更新来源，分支提交不等于新版本 |

> [!IMPORTANT]
> 出厂设置可能监听局域网接口。在启动服务前先检查监听地址，不要把服务暴露给不可信网络。分享日志、截图或配置前，请移除访问令牌、自定义请求头和请求体；不要仅凭备份名称判断其中没有凭据。

本机文件分析和使用外部模型是两件事。启用第三方 AI 服务时，请先确认会发送哪些数据，以及接收方是谁。对敏感文件，优先使用不需要外部模型的本地功能。

## 从源码构建

发布流程使用 JDK 17、Gradle 9.6.1、Android SDK 36、Build Tools 36.0.0 和 NDK 29.0.14206865。原生依赖的版本和准备步骤请以 [构建工作流](.github/workflows/build.yml) 与对应发布标签下的 [发版工作流](.github/workflows/release.yml) 为准。

准备好 SDK、NDK 与原生依赖后，可运行：

```sh
gradle :app:assembleDebug
```

Debug APK 在 `app/build/outputs/apk/debug/`；Release 构建产物在 `app/build/outputs/apk/release/`。本地 Debug 构建并不等同于签名发布包，预置原生库和签名都可能不同。

| 路径 | 内容 |
| --- | --- |
| [`app/src/main/java`](app/src/main/java/) | Android 界面、MCP 服务、文件工作区与 Kotlin 后端适配 |
| [`app/src/main/cpp`](app/src/main/cpp/) | JNI 绑定与原生后端集成 |
| [`app/src/test`](app/src/test/) | JVM 单元测试和测试资源 |
| [`tools/native/`](tools/native/) | Linux、Windows 和 WSL 原生构建及验证入口 |
| [`docs/`](docs/) | 后端说明、发布记录及其他文档 |
| [`CHANGELOG.md`](CHANGELOG.md) | 版本变更记录 |

## 提问与贡献

欢迎通过 [Issues](https://github.com/bilieebiliee1-design/SOMCP/issues) 反馈问题，或提交 PR。报告问题时，请附上 **SOMCP 版本、Android 版本、设备 ABI、相关后端状态、预期与实际结果**。如果需要提供样本，优先用你有权公开的最小示例。不要把私有 APK、密钥或未脱敏日志发到公开 Issue。

提交 PR 时，请说明改动理由、测试过哪些场景、哪些环境还没验证。如果修改了原生依赖或发布流程，也请注明版本和设备验证范围。上方徽标只显示对应 CI 工作流的状态，不代表已经做过 Android 真机测试。

## Star History

<a href="https://www.star-history.com/?repos=bilieebiliee1-design%2FSOMCP&amp;type=date&amp;legend=top-left">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/chart?repos=bilieebiliee1-design/SOMCP&amp;type=date&amp;theme=dark&amp;legend=top-left">
    <source media="(prefers-color-scheme: light)" srcset="https://api.star-history.com/chart?repos=bilieebiliee1-design/SOMCP&amp;type=date&amp;legend=top-left">
    <img width="760" alt="SOMCP 的 GitHub Star 趋势图" src="https://api.star-history.com/chart?repos=bilieebiliee1-design/SOMCP&amp;type=date&amp;legend=top-left">
  </picture>
</a>

[打开交互图](https://www.star-history.com/?repos=bilieebiliee1-design%2FSOMCP&type=date&legend=top-left) · [GitHub 历史数据](https://api.github.com/repos/bilieebiliee1-design/SOMCP/stargazers/history) · [查看当前 Stars](https://github.com/bilieebiliee1-design/SOMCP/stargazers)

曲线会随来源数据自动刷新；数据按日汇总，图片缓存可能延迟，不保证新 Star 立即反映在曲线上。图片未显示时可打开上面的交互图。

## 许可与署名

Copyright © 2026 SOMCP authors。项目按 [GNU Affero General Public License v3.0](LICENSE) 发布。上游地址、署名和分发说明见 [NOTICE](NOTICE)；第三方依赖、子模块、补丁和生成资源遵循各自的许可条款。

分发修改版或重新打包时，请保留版权及许可证声明，注明改动和日期，并按许可证提供完整的对应源代码。仅对自己拥有或已获授权的文件使用本工具。
