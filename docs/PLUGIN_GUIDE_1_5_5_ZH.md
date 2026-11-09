# Android Hardening Gradle Plugin 1.5.5

此版本交付源码和本地 portable Maven 包。包含运行时分析器的集合查询及单次分析内有界读取缓存；固定输入收益与真实项目整包表现见 [构建耗时分析](HARDENING_BUILD_PERFORMANCE_2026_11_08_ZH.md) 和 [真实项目复核](HARDENING_REAL_PROJECT_VALIDATION_2026_11_09_ZH.md)，没有稳定整包提速结论。源码实现、契约测试、真实项目构建、最终产物认证、设备机制和完整业务验收分别记录；API 26 设备运行、登录及支付等业务 QA 需要独立证据。

## 接入与产物身份

在插件仓库运行：

```sh
./gradlew --offline compileKotlin jar validatePlugins verifyPortableHardeningPlugin
```

产物为 `build/distributions/hardening-gradle-plugin-1.5.5-portable-maven.zip` 及其 `.sha256`。先校验外层 ZIP，再解压并校验 `SHA256SUMS`。源码仓库中的 staging 路径为 `build/portable/staging/1.5.5/repository`；独立消费方使用解压后的 `repository`。

消费方统一使用 `-PhardeningPluginRepo=<repository>` 覆盖仓库，并用 `exclusiveContent` 将 `com.holin.android.hardening` 组及 portable POM 中列出的运行依赖精确版本固定到该仓库。过滤器需要同时包含：

```kotlin
filter {
    includeGroup("com.holin.android.hardening")
    hardeningPortableDependencies.forEach { (group, module, version) ->
        includeVersion(group, module, version)
    }
}
```

`hardeningPortableDependencies` 从经过校验的 implementation POM 的 dependency 元素读取 groupId、artifactId、version；两项目 settings 使用禁用 DOCTYPE、外部 DTD/schema 和 XInclude 的 DOM parser。不能只过滤插件组，否则随附的 ASM、aapt2-proto、bundletool 等运行依赖无法从 portable 仓库解析。使用精确 `includeVersion`，避免把 AGP/Kotlin 请求的同模块其他版本一并锁到该仓库。

使用 `pluginManagement.repositories.exclusiveContent` 时，Gradle 不允许项目脚本再添加 `buildscript.repositories`。将已有构建插件仓库移至 `settings.pluginManagement.repositories`，保留原有 `buildscript.dependencies`；例如 Rova 的 R8 raw 仓库只允许 `com.android.tools:r8`，以维持既有 R8 覆盖和专属 portable 过滤。

portable 仓库提供插件及其运行依赖闭包。Gradle distribution、AGP、Kotlin 插件和业务依赖仍需独立安装、缓存或另行准备仓库；已有缓存下的一次 `--offline` app 构建不能证明所有外部前提都已包含在 portable 包中。

根插件声明为：

```kotlin
plugins {
    id("com.holin.android.hardening") version "1.5.5" apply false
}
```

`gradle.properties` 中的 `hardeningPluginJarSha256` 应来自经过校验的实现 JAR：`com/holin/android/hardening/hardening-gradle-plugin/1.5.5/hardening-gradle-plugin-1.5.5.jar`。消费项目的 settings 在解析插件前校验该 SHA256，防止相同版本号指向另一个候选。更换候选时先核对包和实现 JAR，再更新 pin。插件 marker JAR、instrumented cache JAR 和原实现 JAR 的哈希不能互换。

历史 1.5.4 包、mapping registry、lineage 和旧产物保留。版本升级不要求删除 mapping；名称契约变化应由报告说明。Rova 的 legacy plugin 基线位于受版本管理的 `hardening/legacy-plugin-baseline.json`；生成缓存和历史构建证据仍在本地目录。

## 保护开关和边界

```kotlin
androidHardening {
    runtimeProtection {
        adaptToastResourceCalls.set(true)
        adaptTextViewResourceSetters.set(false)
        images {
            adaptCodeReaders.set(true)
        }
    }
}
```

两个新增开关默认均为 false。Toast 适配只处理 `Toast.makeText(Context, int, int)`，保留调用方 Context 和 duration，先通过原 Context 获取解密文本，再调用 CharSequence 重载。既有 `getString`、格式化和资产保护策略继续生效。

自有模块 R 符号自动由 ownership 模块的 Android namespace 与当前变体的合并资源 ID 证明。聚合 R.jar 中的其他 namespace 不因文件路径位于 app 构建目录而成为自有资源。未知归属、ID 无法对应或同名冲突继续排除。

图片代码读取仅在完整闭合后放行：支持平台 `setBackgroundResource`、`setImageResource`、平台和 AndroidX `getDrawable`，并跟踪参数、返回值、私有字段及可证明封闭的调用。保留原读取调用和 XML Drawable 加载。单纯 `new BitmapDrawable` 不代表对受保护对象的类型依赖；对该对象的 `CHECKCAST`、`INSTANCEOF`、原始 BitmapFactory 解码、未知外部消费者、公开返回契约和未闭合动态分派仍拒绝。

公开 setter 写入的可变接口字段不会仅因当前可见 initializer 使用安全实现而成为精确 receiver。私有 final 字段仍需证明构造时的具体分配及其实际方法体；`WeakHashMap`、`SparseArrayCompat` 等类名也不构成缓存键、值或动态分派安全的证明。例如 AppCompat 的公开 `ResourceManagerInternal.setHooks` 可替换接口实现，相关调用链中的图片会保留普通 Drawable 加载路径，排除运行时图片保护，并报告具体未闭合方法。独立的静态图片转换仍按各自规则执行。

本轮最终 Vemora/Rova 候选中的 `ic_emoji_del` 未证明读取闭合，按 `UNADAPTED_BYTECODE_READER` 安全排除，未实现该指定资源的运行时保护增量。Rova 对该资源仍执行既有静态 WebP 转换；字节变化不能替代运行时保护证明。不同资源 ID 的 `ic_chat_emoji_del` 即使源字节相同，也不能作为 `ic_emoji_del` 的成功证据。Vemora 最终候选中 selector/ucrop 资源的实际运行时闭合保护数均为 0；模块 R 归属识别的合成测试证明与这些因 XML 或未知读取路径而排除的真实候选结果分开记录。

候选清单保留全部资源及原因，未放行条目仍计入原统计分母。XML 字符串、NinePatch、系统资源及未闭合 SDK 重定位不扩大保护。旧 DSL 和 1.5.4 报告仍可读取。

## 泛型 Binding、资源收缩及名称契约

CodeMapping 从自有字节码的 Signature 和可证明的泛型反射链生成精确 Binding、static inflate、Activity/Fragment/Dialog 继承规则，允许类名混淆。普通非反射泛型不触发保护。Object、raw 或无法确定具体 Binding 的反射链失败；不需要维护业务类白名单或全局 Binding keep。

自动契约要求反射 receiver 来自 `this.getClass()`，并通过同一闭合数据流取得直接泛型父类、类型参数数组和固定参数索引；正式 bound 的类型变量别名会递归解析。索引必须确实指向 ViewBinding bound，且直接父类参数与规则中解析的类型一致。泛型参数数组写入、未知消费者和逃逸继续失败。`getMethod`/`getDeclaredMethod` 的参数数组只接受局部闭合的 `LayoutInflater` 或 `LayoutInflater,ViewGroup,boolean` 签名，具体 Binding 必须声明对应的 public static `inflate`；未知参数数组、其它重载及无法证明的继承查找不会静默放行。

最终 resources.pb 中的每个配置区分 `DIRECT_FILE`、`ALIAS_PRESERVED`、`INLINE_VALUE_PRESERVED` 和 `REMOVED_BY_SHRINKER`。只有真实文件配置进入文件转换；合法 alias、内联值和已收缩配置保留原语义，真正缺失的文件继续失败。解释记录位于 `controlled-transformations.json` 的 `resourceConfigurations`。

当所有匹配的自有资源均被合法收缩、别名化或内联，且配置分类完整时，状态为 `NO_TRANSFORMABLE`。该状态仍核对源码归属、保留命名 history 和 class assignments，并将移除的资源 assignments 正常转为 tombstone；资源转换计数与字节数为零，resources.pb 输入输出摘要相同。它不代表资源相似度改善，也不会放宽 similarity gates。无匹配源码、真实文件缺失或损坏输入仍失败。旧报告省略状态时按原有 `TRANSFORMED` 解释。

名称规划纳入项目规则及实际解析的依赖 consumer rules。支持可证明的整类 `-if class *`/`**` + `<1>` 条件、条件成员、类/字段注解和继承约束；`allowobfuscation` 不被当作保留类名。无法证明的条件不猜测为无条件 keep。

## 构建入口和最终认证

完整入口同时生成同一轮 AAB 和通用 APK：

```sh
./gradlew --offline :app:assembleDemoReleaseHardening
# 或显式授权的兼容入口
./gradlew --offline -PandroidHardening=true :app:hardeningAssembleDemoRelease
```

仅 AAB 入口：

```sh
./gradlew --offline :app:bundleDemoReleaseHardening
```

独立字符串预检不生成最终交付认证：

```sh
./gradlew --offline :app:checkHardeningDemoReleaseRuntimeStrings
```

稳定报告路径为 `build/reports/hardening/<variant>/delivery-verification.json`，本轮目录另有 `delivery-verification-aab.json` 或 `delivery-verification-apk.json`。报告绑定 build identity、输入指纹、原插件 SHA256、ordinary/signed AAB、APK、mapping 与各阶段报告 SHA256。仅 AAB 构建的 APK 状态为 `NOT_GENERATED_THIS_INVOCATION`，即使磁盘上留有旧 APK 也不计入本轮。

`pluginArtifact` 记录 Gradle 实际解析的实现 JAR 与加载的 codeSource，分别计算普通文件 SHA256；instrumented cache 副本单独记录，不能替代原 JAR。配置了 `hardeningPluginJarSha256` 时，交付核验还会与实际解析的原 JAR 比较，错误 pin 直接失败。源码 includeBuild 使用 classes 目录时，报告明确标记 `CANONICAL_CLASSES_DIRECTORY_HOLIN_1_3`，该目录摘要不等于发布 JAR 的 SHA256。

启用 `junkCode` 时，最终交付报告还绑定本轮生成 inventory、签名 AAB 和本轮 APK 的垃圾代码核验报告，核对 namespace、variant、lineage seed、content salt、inventory 摘要及配置计数。有生成方法时，每个最终产物都必须证明启动入口到全部配置生成方法的调用链；缺少报告、报告哈希不符或仅证明部分方法可达时不能生成完整 PASS。零生成方法明确标记调用链核验不适用。仅 AAB 入口的垃圾代码 APK 状态同样为 `NOT_GENERATED_THIS_INVOCATION`。

`runtime-strings-final.json.finalArtifactVerified` 保留原阶段含义。新交付任务重新读取签名 AAB，认证解密每个受保护字符串的全部配置并与原值比对，同时恢复原始图片和资产 bytes；通过后才在独立报告中记录最终认证。该静态认证不代表设备 Drawable 状态、页面初始化或业务 QA 已通过。

## 兼容范围和验证口径

| 层次 | 配置 | 说明 |
| --- | --- | --- |
| 插件最低能力 | Gradle 8.10+、AGP 8.8+、JDK 17+、Kotlin Android 2.3+ | 仍需通过 AGP public capability probe；最低版本声明不等于所有组合实测 |
| 插件源码构建 | Gradle 8.13、JDK 17 | 当前仓库工具链；实际命令结果见候选验证记录 |
| Vemora / Rova | AGP 8.10.1、Gradle 8.11.1、Kotlin 2.3.0、JDK 17、minSdk 26、compile/target 36 | 真实项目构建结果按候选 SHA256 单独记录 |
| 设备机制 | Samsung API 35、API 35/36 模拟器 | 与最终 APK SHA256 绑定的运行证据单列 |
| API 26 与完整业务 | API 26 运行、登录/支付等 | 待验；不由编译、Retrace 或静态认证替代 |

性能比较固定输入、JDK、heap、workers 和缓存状态，至少三组配对，记录 wall time、peak RSS 和整包耗时。方法事实预计算与保护扩展总成本分别比较；分析保留 ASM 来源传播、闭合判断及每轮收敛，不按第三方包或方法大小跳过，也不跨轮缓存可变 taint。曾试验的 `ExactSourceInterpreter` 已因峰值 RSS 回归撤回；可选 memoization、分配优化及 resolved-target 收窄也已因缺少可重复收益证据撤回。未完成或受主机并行负载影响的样本不构成性能通过证据。当前候选不声明构建或运行时性能收益；完整配对样本用于记录扩展保护的成本观察。

## 常见失败

| 诊断 | 处理 |
| --- | --- |
| 插件 SHA256 不匹配 / JAR 缺失 | 核对 `hardeningPluginRepo` 和已审核 portable 包；不要用改版本号或跳过校验掩盖候选混用 |
| 泛型 Binding 为 Object/raw/缺少 inflate | 保留失败证据，修复可证明的继承或反射契约；不要添加全局 Binding keep 绕过 |
| 缺真实资源文件 / resources.pb 损坏 | 检查同一轮 ordinary AAB 与生产资源；合法 alias/收缩移除会在分类报告中单列 |
| 名称不一致 | 核对 effective project/consumer rules、保留原因及历史 mapping；不要删除 lineage 消除差异 |
| `UNPROVEN_RESOURCE_SYMBOL_OWNER` | 检查 ownership 模块 namespace 与当前变体最终 ID，不能按同名资源猜测归属 |
| 图片未闭合 / 具体类型依赖 | 阅读条目的类、方法和原因；保留原资源，避免把未知读取强行纳入保护 |
| delivery 报告缺失、stale 或 hash 不一致 | 重跑完整入口并核对本轮所有输入/报告，旧 APK 和旧报告不能补齐新候选证据 |

调用后的自动清理保留最终产物、必要报告和 durable state。设备安装与运行仍需使用明确授权入口或独立受控验证；本地提交、portable 包和远程发布的实际状态分别记录。
