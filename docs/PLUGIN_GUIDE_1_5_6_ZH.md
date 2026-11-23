# Android Hardening Gradle Plugin 1.5.6

1.5.6 将复杂混淆字节码的运行时分析修复并入正式版本号。修复适用于异常处理边密集的大方法：此前 ASM 的来源集合在多轮数据流合并中持续增长，小容量读取缓存又使复杂方法难以复用，表现为 Hardening 任务长时间占用 CPU。

## 修复范围

- 将与资源证明无关的指令来源投影为每个 interpreter 独立的未知来源，并保留单槽和双槽值宽度。资源 ID、参数、字段、返回值、容器身份、动态资源名和整数格式化证明所需信息继续参与传播。
- 未知来源在控制流合并后仍可见，不能把已知和未知的 `getIdentifier` 参数混合误判为常量；包含受支持数字格式化的调用保留所需的全部来源信息。
- 缓存候选仍限制为 32 个不直接读取资源的复杂方法，按指令数与异常处理数量的乘积排序；单方法观察上限从 4,096 增至 65,536。摘要变化、资源观察和容量超限仍触发失效。
- 分析期间检查线程中断，`--info` 输出每轮耗时、分析/复用方法数及复杂方法位置，便于区分持续计算和停滞。

这次升级的生产实现与已完成真实应用打包验证的 `1.5.5-local.20261110.2` 对齐。版本元数据、原始实现 JAR 哈希和 portable 坐标改为 1.5.6；候选版本的应用产物及设备证据应保留原版本标识。

## 构建和接入

在插件仓库执行：

```sh
./gradlew --offline --no-daemon compileKotlin jar validatePlugins verifyPortableHardeningPlugin
```

生成：

- `build/distributions/hardening-gradle-plugin-1.5.6-portable-maven.zip`
- `build/distributions/hardening-gradle-plugin-1.5.6-portable-maven.zip.sha256`
- `build/portable/staging/1.5.6/repository`

先核对 ZIP 外层 SHA-256，解压后核对内部 `SHA256SUMS`。独立项目使用解压后的 `repository`，源码仓库内联调可使用版本化 staging 仓库。

```kotlin
plugins {
    id("com.holin.android.hardening") version "1.5.6" apply false
}
```

消费项目同步更新 `hardeningPluginRepo` 和 `hardeningPluginJarSha256`。哈希应取自校验后的原始实现 JAR：

```text
repository/com/holin/android/hardening/hardening-gradle-plugin/1.5.6/hardening-gradle-plugin-1.5.6.jar
```

`pluginManagement.repositories.exclusiveContent` 应继续精确包含插件组与 portable POM 的运行依赖版本。完整接入和配置边界见 [1.5.5 说明](PLUGIN_GUIDE_1_5_5_ZH.md)。Gradle、AGP、Kotlin 和应用依赖的离线准备仍由消费环境提供。

原任务入口继续使用，例如：

```sh
./gradlew --offline --info :app:bundleDemoReleaseHardening
```

已有 mapping、registry、lineage 和旧版 portable 仓库可继续保留。新包发布身份从实现 Manifest、实现 POM 和插件 marker POM 一起核对。

## 验证口径

修复候选的真实应用加固任务已完成：最终一轮耗时 22 分 23 秒，其中 31 轮分析累计约 7 分 42 秒。不同重建条件下的耗时不能用来声明固定倍数提速，也不能将这份候选构建改写为 1.5.6 的完整应用构建。

候选的临时回归验证分别通过 11 个和 5 个测试方法，包含 10 类资源闭包与原分析器的对照、未知分支、格式化、容器/别名、缓存失效和中断响应。临时测试源码及辅助输入已按要求清理。升级交付时应单独记录 1.5.6 的生产构建、portable 校验、实现字节码一致性和消费方解析结果。

本轮版本身份和消费方解析结果见 [1.5.6 本地交付验证](RELEASE_1_5_6_VERIFICATION.md)。本地 portable 包不是远程 Maven 或 Plugin Portal 发布；编译、静态产物认证与设备/API26/业务回归分别记录。源码中的既有版本固定测试仍保留其历史预期，不能将旧版本契约测试当作 1.5.6 验收结果。
