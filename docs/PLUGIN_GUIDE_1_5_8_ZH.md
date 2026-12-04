# Hardening 1.5.8 升级与 legacy 基线迁移

将插件版本、portable Maven 仓库路径和实现 JAR SHA-256 一起更新为本次交付值。核对 portable ZIP 的 `.sha256` 和解压目录的 `SHA256SUMS`。1.5.8 包含 1.5.7 的 WebP codec 修复，消费端可直接使用插件自带的 reader 和 writer。

## 从 1.5.4 升级涉及的变化

| 版本 | 消费项目可观察到的变化 |
| --- | --- |
| 1.5.5 | 为泛型 ViewBinding 反射生成 R8 规则。`delivery-verification.json` 将本轮签名产物、mapping 和报告的摘要关联起来。[接入说明](PLUGIN_GUIDE_1_5_5_ZH.md) |
| 1.5.6 | 运行时字节码分析减少无关指令的来源集合，并复用满足条件的方法分析结果。`--info` 可查看每轮耗时和复用数量。[分析与验证](PLUGIN_GUIDE_1_5_6_ZH.md) |
| 1.5.7 | 通过插件类加载器注册 WebP reader 和 writer，避免 Gradle 进程提前初始化 ImageIO 后把可处理的图片判为不支持。[修复说明](PLUGIN_GUIDE_1_5_7_ZH.md) |
| 1.5.8 | 旧插件审计报告基线与实测任务名、冻结区域的位置和摘要。迁移 flavor 时可单独生成候选基线，由应用维护者审阅后采用。 |

## 为改名后的 flavor 生成候选基线

从应用现有的 `androidHardening.legacyPlugins.baselineFile`（schema v3）出发。例如应用的 variant 为 `demoRelease` 时，在应用根目录执行以下命令。

```sh
./gradlew --offline :app:generateHardeningLegacyBaselineCandidateDemoRelease
```

在模块的 `build/reports/hardening/demoRelease/legacy-baseline/` 查看 `changes.txt`，并将 `candidate.json` 与正式基线比较。差异按字段列出旧值和实测值，包括源文件 Git blob 与 SHA-256、冻结区域摘要、由任务类型识别出的真实 Gradle 任务名。源文件有其他编辑时，整文件摘要也会变化。审阅 DSL 改动和任务名，确认符合应用预期后，再把候选内容写入应用的 `baselineFile` 并提交。

候选生成会验证已有插件声明、版本来源、实现 JAR 摘要、扩展和任务类型。定位标记缺失或重复、插件缺失、版本或实现身份变化时，命令会报错并给出原因。`captureHardeningBaseline<Variant>` 继续用于 AAB/APK 相似度比较。加固 Release 入口始终校验应用配置的正式基线。

1.5.8 的实现 JAR、portable ZIP 摘要和应用实测结果见[本地交付验证](RELEASE_1_5_8_VERIFICATION.md)。
