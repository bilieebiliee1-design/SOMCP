# SOMCP 文档

安装、设备要求和首次使用请从[项目首页](../README.md)开始。这个目录收录可长期引用的技术说明、接口格式和版本记录；正式 APK 不放在这里。

## 按任务查找

| 我想做什么 | 从哪里开始 |
| --- | --- |
| 下载正式 APK、核对版本或校验文件 | [GitHub Releases](https://github.com/bilieebiliee1-design/SOMCP/releases) |
| 查两个版本之间改了什么 | [变更日志](../CHANGELOG.md)；[历次发布说明](releases/)只收录部分版本，没有对应文件并不代表未发布 |
| 确认 Flutter AOT 后端的兼容范围 | [Blutter 后端说明](blutter-backend.md) |
| 核对 Blutter 请求和返回字段 | [请求 JSON Schema](schemas/blutter-request.schema.json) · [结果 JSON Schema](schemas/blutter-result.schema.json) |
| 判断一项测试覆盖了什么 | [应用单测](../app/src/test/) · [CI 核验配置](../.github/workflows/test-v11.yml)；JVM 单测不能代替真机验证 |
| 查项目许可和署名 | [LICENSE](../LICENSE) · [NOTICE](../NOTICE)；历史合规材料保留在 [legal/](legal/) |

## 维护依赖时查哪里

| 哪一层 | 可核对的依据 |
| --- | --- |
| Android 应用 | [版本目录](../gradle/libs.versions.toml)收拢外部依赖和插件坐标；[应用模块配置](../app/build.gradle.kts)选择依赖、SDK 和 ABI；[项目设置](../settings.gradle.kts)声明依赖仓库 |
| 原生依赖 | [.gitmodules](../.gitmodules)记录上游地址和本地路径，**实际提交版本由父仓库的 gitlink 固定**。先核对版本，再判断 [third_party/](../third_party/) 下的补丁是否仍需保留 |
| 原生构建脚本 | [tools/native/](../tools/native/) 集中收录 Linux、Windows 和 WSL 的构建及验证入口。仓库根目录只保留项目配置与文档。 |
| 原生工具链 | [tools/toolchains/](../tools/toolchains/) 集中保存各 Android ABI 的交叉编译模板；本机 WSL 配置构建时生成到 `build/`。 |
| 预编译组件 | [app/libs/](../app/libs/) 和 [app/src/main/jniLibs/](../app/src/main/jniLibs/) 包含随项目分发的构建输入，不是可以按后缀整批清理的缓存 |
| 正式发布 | [发布工作流](../.github/workflows/release.yml)记录打包和产物验证步骤。要复核旧版，请打开**该发布标签**下的配置，而不是默认分支上的版本 |

新增后端说明时，写明适用版本、已验证的平台和已知限制；接口字段直接引用 Schema，不再复制一份。保留旧版本说明及被变更日志引用的证据文件，以免历史链接失效。只包含一次运行结果的本机日志、临时 APK 和个人配置不要提交。
