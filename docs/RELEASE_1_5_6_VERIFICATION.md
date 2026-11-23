# 1.5.6 本地交付验证

日期：2026-11-10。1.5.6 将已验证的运行时来源分析、复杂方法读取缓存、中断响应和分轮进度日志修复纳入插件的正式版本号，交付本地 portable Maven 包。

## 产物身份

| 产物 | SHA-256 |
| --- | --- |
| `build/distributions/hardening-gradle-plugin-1.5.6-portable-maven.zip` | `eb7e6ee32f0c0419575d41afd653388ef5f7163780444d3e733d79437fcb25ae` |
| `hardening-gradle-plugin-1.5.6.jar` | `a175cd9587b91d654ede319d3a467f9f3653f6561b40afc92deb43d427980f17` |

便携 ZIP 大小为 27,406,704 字节。实现 JAR Manifest、实现 POM、插件 marker POM 和 marker 依赖的实现版本均为 `1.5.6`，插件 ID 为 `com.holin.android.hardening`。ZIP CRC、外层 `.sha256` 和内部 `SHA256SUMS` 的全部 75 个文件均校验通过。实现 JAR 和 sources JAR 均包含新增的 `RuntimeSourceInterpreter`。

## 生产构建和消费验证

执行：

```sh
./gradlew --offline --no-daemon --console=plain \
  compileKotlin jar validatePlugins verifyPortableHardeningPlugin
```

结果为 `BUILD SUCCESSFUL in 23s`。

与 `1.5.5-local.20261110.2` 的已验证实现 JAR 比较，1,877 个非 Manifest 条目逐字节一致；版本 Manifest 随正式版本号更新。上一轮真实应用的完整加固打包结果仍归属于该候选，耗时 22 分 23 秒，不能标记为 1.5.6 的新整包结果。此前临时回归验证和清理后的生产构建证据继续按候选身份保留。

消费方更新插件版本、portable 仓库路径和原实现 JAR 的 SHA-256 后执行：

```sh
./gradlew --offline --no-daemon --console=plain \
  buildEnvironment help --task :app:bundleRovaReleaseHardening
```

结果为 `BUILD SUCCESSFUL in 11s`，依赖报告显示 marker 和实现均解析为 `1.5.6`，原加固入口可以加载。此检查验证接入与任务注册，没有重新执行完整应用加固任务。

## 源码及验证范围

本次版本整理没有新增或修改测试、fixture 和测试专用依赖。对照开始前清单，原有 132 个测试相关文件保持一致，175 个生产源文件与已验证候选保持一致；变更覆盖版本、CI 产物路径、消费示例、接入文档及消费方的版本固定。两个仓库的 `git diff --check` 均通过。

未运行全量 JVM/功能测试和远程 CI。部分既有发布契约测试仍固定检查 1.5.4 版本，本次按测试清理要求保留原文件，不能将它们描述为 1.5.6 的通过证据。既有 CI 全量检查中的这些旧版固定预期仍需另行处理。

证据保存在本地 `build/reports/release-1.5.6-20261110/`，包括 `plugin-build.log`、`rova-integration.log`、`version-proof.json`、`source-audit.json` 和最终交付索引。未新增设备/API26/业务验收，未提交、推送或发布到外部仓库。
