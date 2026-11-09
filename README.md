# Android Hardening Gradle Plugin 1.5.5

1.5.5 包含泛型 ViewBinding 反射契约、资源收缩配置分类、实际依赖 consumer 规则和最终签名产物认证；支持显式启用的 Toast 资源调用及图片代码读取保护，并加入运行时分析器的集合查询和有界读取缓存优化。接入、兼容范围、交付报告与故障处理见 [1.5.5 升级说明](docs/PLUGIN_GUIDE_1_5_5_ZH.md)。固定输入分析器的性能收益不能外推为稳定的整包提速，详见 [真实项目复核](docs/HARDENING_REAL_PROJECT_VALIDATION_2026_11_09_ZH.md)。本版本提供源码和本地 portable Maven 包；远程发布、设备及完整业务验收分别记录。下文的历史发布包说明仍按其标注版本使用。

1.5.5 本地交付包为 `build/distributions/hardening-gradle-plugin-1.5.5-portable-maven.zip`，外层校验文件为 `build/distributions/hardening-gradle-plugin-1.5.5-portable-maven.zip.sha256`。校验后解压并核对内部 `SHA256SUMS`，消费方使用插件版本 `1.5.5` 及解压后的 `repository`。

选定的加固构建默认支持垃圾代码生成：100 个普通类、8 个禁用且不导出的 Activity、
每类 10 个生成方法、对应布局及各 40 个 drawable/string。使用 `androidHardening.junkCode`
配置数量或关闭，普通构建不接入。Application 构造完成时调用全部生成的计算方法，
每个应用进程通常只执行一轮，并保留精确 R8 规则；默认额外生成 1 个运行入口类。
配置、启动开销、复现行为和最终调用链核验见
[垃圾代码生成说明](docs/junk-code-generation.md)。

[English](README.en.md) | [更新日志](CHANGELOG.md) | [1.5.5 升级说明](docs/PLUGIN_GUIDE_1_5_5_ZH.md) | [1.5.4 升级说明](docs/PLUGIN_GUIDE_1_5_4_ZH.md) | [受控转换与适用性](docs/controlled-transformations.md)

1.5.4 在既有运行时分析和自动清理能力上加入垃圾代码生成及启动调用。继承 1.5.3 对运行时分析器的来源集合及诊断分配优化，精确支持可证明安全的整数格式化，并在每次 Hardening 调用的全部消费者结束后自动清理一次性工作文件。保留 1.5.2 的字符串分级保护、独立预检、资源 ID 容器传播及既有 DSL、任务和报告兼容性。本次交付使用独立的本地 Maven 包，
不覆盖 1.4.2。构建后校验 `build/distributions/hardening-gradle-plugin-1.5.4-portable-maven.zip.sha256`，
解压并校验内部 `SHA256SUMS`，消费方以插件版本 `1.5.4` 和 `-PhardeningPluginRepo=<解压目录>/repository` 接入。
下文的已发布 1.4.2 下载地址及启动器固定校验值继续对应已发布版本；本地验证版使用消费项目的 `./gradlew`。
适用范围、排除原因和内容保护报告见 [运行时资源保护](docs/runtime-content-protection.md)。

`com.holin.android.hardening` 是一个面向 Android Application Variant 的本地二进制 Gradle 插件。它在显式授权的
Variant 和显式声明的代码/资源所有权范围内，复用 R8 映射、稳定化自有名称、审计外部契约、改写并重新签名 AAB，
生成通用 APK，并输出可审计的映射、语义、相似度和设备验收证据。默认 `enabled=false`，普通构建图不依赖任何
Hardening 任务。

## 安全边界

- 只把 `ownership` 中声明的 Android 模块和生产 source set 当作可改写输入；依赖、生成目录、测试目录和显式排除包不归插件所有。
- 无法解析的 App 反射、资源字符串查找、硬编码类/成员/资源/路由/URI/URL/文件名引用会失败关闭。插件不能安全地重命名未解析的外部、JNI、JavaScript、反射或序列化契约。
- 潜在 Bean 字段、没有显式 `@SerializedName` 的 Gson 模型字段、Java Serializable、ObjectBox Entity、JNI native 方法和 `@JavascriptInterface` 名称会被保留并报告；最终 DEX 还会复核潜在 Bean 字段名。
- 资源名称可以变化，但 v1 强制保持资源 ID；外部命名、通知图标、动画、NinePatch、依赖和生成资源有安全排除。
- 该插件不保证任意意义上的反逆向，也不保证绕过模糊检测器。相似度分数只描述插件定义的自有 AAB/APK 结构和内容，不等于安全等级、商店审核结果或第三方检测器结论。
- 插件不上传、发布或通知任何外部系统。`hardeningRun<Variant>` 是唯一授权设备执行入口，会安装并启动 APK；不要把 Hardening 任务与 `upload`、`publish`、`install` 或 `notify` 任务放在同一次调用中。

## 最低工具链和前置条件

- Gradle 8.10+
- AGP 8.8+
- JDK 17+
- Kotlin Android Plugin 2.3+
- Android SDK、Build Tools、Platform Tools，以及消费项目自己的 Gradle Wrapper

版本满足最低值仍不是充分条件。插件启动时会运行 AGP public API capability probe，检查当前 AGP 是否仍提供所需的
公开 Variant、Artifact、Signing、AAPT2 等能力；缺少能力会失败，而不会退回私有 API 或猜测兼容性。

发布包不携带 AGP 或 Kotlin 插件/runtime；消费项目按自己的版本解析它们。便携 ZIP 携带 Hardening 实现、插件 marker、
固定运行时依赖、`LICENSE`、`NOTICE`、`THIRD_PARTY_LICENSES.txt`、`verification-metadata.xml` 和 `SHA256SUMS`。

## 校验并准备 Release ZIP

先从同一 Release 获取 ZIP 和发布的 SHA-256，再进行解压。不要只相信文件名。

```shell
shasum -a 256 -c hardening-gradle-plugin-1.4.2-portable-maven.zip.sha256
mkdir -p .local/hardening-1.4.2
unzip -q hardening-gradle-plugin-1.4.2-portable-maven.zip -d .local/hardening-1.4.2
(cd .local/hardening-1.4.2 && shasum -a 256 -c SHA256SUMS)
```

Linux 可使用 `sha256sum -c hardening-gradle-plugin-1.4.2-portable-maven.zip.sha256` 校验外层 ZIP，并使用
`sha256sum -c SHA256SUMS` 校验解压内容。PowerShell 可用
`Get-FileHash .\hardening-gradle-plugin-1.4.2-portable-maven.zip -Algorithm SHA256` 对照 Release 值。
如启用 Gradle dependency verification，可审阅后把 ZIP 中的 `verification-metadata.xml` 放到消费项目的
`gradle/verification-metadata.xml`。

## CI 与 Release 边界

push/pull-request 工作流使用 JDK 17，校验 Wrapper 的两类 checksum，执行环境、单元测试、完整 functional TestKit 和
便携 ZIP 校验任务，并强制构建两次逐字节一致的便携 ZIP。现有二进制消费 fixture 从解压后的 Maven 发布物解析插件，
不使用 `includeBuild`。独立的手动/每周 Offline TestKit 工作流先联网准备 checksum 固定的
Gradle/AGP/Kotlin/AAPT2 矩阵，再在同一宿主上离线构建、校验两次并比较结果。

两个工作流都只具有仓库只读权限。ZIP 只在 runner 本地用于比较，job 结束即丢弃；CI 不上传 artifact、不发布插件或
Maven 仓库、不创建 Release/tag、不安装或运行 App，也不通知外部系统。完成本地审阅并获得明确授权后，Release 交付
仍由 Actions 之外的本地手动命令执行：

```shell
gh release upload v1.4.2 \
  build/distributions/hardening-gradle-plugin-1.4.2-portable-maven.zip \
  build/distributions/hardening-gradle-plugin-1.4.2-portable-maven.zip.sha256
```

## `hardeningw` 启动器

启动器要求 `--project-dir`、`--` 分隔符和至少一个转发给消费项目 Wrapper 的参数。它校验 JDK/Wrapper/SDK，下载并按固定
Release SHA-256 和内部 `SHA256SUMS` 验证 ZIP，原子写入版本缓存，再注入
`-PhardeningPluginRepo=<cache>/1.4.2/repository`。下载不可用时，在插件源码目录运行还可回退到本地
`packagePortableHardeningPlugin`。

POSIX:

```shell
./hardeningw --project-dir ./consumer -- \
  :mobile:bundleDemoQaHardening
```

PowerShell:

```powershell
.\hardeningw.ps1 --project-dir .\consumer -- `
  :mobile:bundleDemoQaHardening
```

Batch:

```bat
hardeningw.bat --project-dir .\consumer -- :mobile:bundleDemoQaHardening
```

查询启动器版本：`./hardeningw --version`。自定义缓存只使用 `HARDENING_CACHE_HOME`；默认位于 Gradle 用户缓存下。

## 直接消费解压后的 Maven 仓库

完整的中性示例位于 [`examples/multi-module-consumer`](examples/multi-module-consumer)。Hardening 插件组只从本地解压仓库
解析；AGP/Kotlin 和应用依赖仍由消费项目的常规仓库解析。不要使用 `includeBuild`，也不要声明未发布的远程
Hardening 坐标。

```kotlin
// settings.gradle.kts
pluginManagement {
    val hardeningRepository = providers.gradleProperty("hardeningPluginRepo").orNull
        ?: error("Pass -PhardeningPluginRepo=<extracted>/repository")
    repositories {
        exclusiveContent {
            forRepository {
                maven {
                    name = "ExtractedHardeningPlugin"
                    url = uri(hardeningRepository)
                }
            }
            filter {
                includeGroup("com.holin.android.hardening")
            }
        }
        google()
        mavenCentral()
        gradlePluginPortal()
    }
}
```

```kotlin
// 根 build.gradle.kts
plugins {
    id("com.android.application") version "8.13.2" apply false
    id("org.jetbrains.kotlin.android") version "2.3.0" apply false
    id("com.holin.android.hardening") version "1.4.2" apply false
}
```

```kotlin
// Application 模块 build.gradle.kts
plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("com.holin.android.hardening")
}
```

直接运行：

```shell
./gradlew -PhardeningPluginRepo=.local/hardening-1.4.2/repository \
  :mobile:bundleDemoQaHardening
```

在真实项目中先配置生产源码、Variant 签名和已经应用的 legacy plugin，审阅并捕获真实 legacy plugin baseline；中性示例的
`com.example.legacy` 只是占位，不能直接用于生产构建。以下命令分别调用，不把普通包和 Hardening 包混为一个构建结果：

```shell
./gradlew -PhardeningPluginRepo=.local/hardening-1.4.2/repository \
  -PandroidHardening=false :mobile:bundleDemoQa
./gradlew -PhardeningPluginRepo=.local/hardening-1.4.2/repository \
  :mobile:bundleDemoQaHardening
./gradlew -PhardeningPluginRepo=.local/hardening-1.4.2/repository \
  -PandroidHardening=true :mobile:captureHardeningBaselineDemoQa
./gradlew -PhardeningPluginRepo=.local/hardening-1.4.2/repository \
  -PandroidHardening=true :mobile:compareHardeningDemoQa
```

先审阅首次构建的 mapping、签名和报告，再捕获不可变 baseline；配置身份变化后需明确重新捕获。需 APK 时可单独运行
`:mobile:assembleDemoQaHardening`；设备安装/启动只有 `hardeningRunDemoQa` 会执行，本 Release 验证未运行该任务。

## 完整 `androidHardening` Kotlin DSL

下面展示 v1 的推荐公开接口。路径、插件声明和迁移描述文件必须替换为消费项目真实且已审阅的输入。v1 在插件内部固定开启
旧插件兼容校验，仍要求真实 baseline 和至少一个已声明且实际应用的旧插件；没有绿色项目旁路。总开关和固定种子分别使用
`-PandroidHardening` 与 `-PandroidHardeningFixedSeed`，旧 `enabled` 和 `reproducibility.fixedSeed` 只作为 deprecated fallback。
自动状态迁移可以关闭；启用时必须先捕获真实 descriptor，不能复制占位内容。

已有规则文件可直接写为 `proguardRules("proguard-rules.pro", "library-rules.pro")`；需要原样保留或追加规则时，使用下面的配置块。
`code { diversification { ... } }` 继续用于调整覆盖率、距离和增长阈值。旧设备配置中关闭自动回退并提供显式覆盖值的写法仍然兼容；关闭设备自动选择时必须提供序列号。

```kotlin
androidHardening {
    projectKey.set("demo")
    targetVariants("demoQa")

    ownership {
        generatedPackagePrefixes.add("com.example.demo.generated")
        excludedPackagePrefixes.add("com.example.demo.external")

        module(":mobile") {
            sourceSets.addAll("main", "demo")
            manifestFiles.from(layout.projectDirectory.file("src/demo/AndroidManifest.xml"))
            images {
                formats(PNG, WEBP)
                include("src/main/res/drawable/**/*.png")
                include("src/demoResources/res/drawable/**/*.webp")
                exclude("src/main/res/drawable/**/*.9.png")
                exclude("src/demoResources/res/drawable/no_rewrite/**/*.webp")
            }
        }
        module(":core") {
            sourceSets.add("main")
        }
        module(":media") {
            sourceSets.add("main")
        }

        hardcodedReferences {
            kinds.set(setOf(CLASS_NAME, MEMBER_NAME, RESOURCE_NAME, ROUTE, URI, URL, FILE_NAME))
            includeGlobs.set(listOf("src/**/*.kt", "src/**/*.java", "src/**/*.xml"))
            excludeGlobs.set(listOf("**/test/**", "**/androidTest/**"))
            failOnUnresolvedOwnedReference.set(true)
        }
    }

    proguardRules {
        sourceFiles.from("proguard-rules.pro")
        preserveExactRules.from("hardening-preserve-exact.pro")
        additionalRules.from("hardening-additional.pro")
    }

    mapping {
        storeDirectory.set(rootProject.layout.projectDirectory.dir(".hardening/mappings"))
        lockTimeoutSeconds.set(60)
    }

    // These aliases keep the configurable protection scope readable. Each block is optional.
    dependencyProtection {
        enabled.set(true)
    }
    nativeProtection {
        enabled.set(true)
        includes.add("base/lib/**/*.so")
    }
    assetProtection {
        enabled.set(true)
        includes.set(setOf("owned/images/*.png"))
        images.set(true)
    }
    componentProtection {
        enabled.set(true)
        includes.add("com.example.demo.MainActivity")
    }

    // Coverage, distance, and growth thresholds remain configurable.
    code {
        diversification {
            minimumCoverage.set(0.50)
            minimumSimHashDistance.set(4)
            maximumGrowth.set(0.05)
            enforceMaximumGrowth.set(false)
        }
    }
    resources {
        bitmapDiversification {
            minimumCoverage.set(0.90)
            minimumPHashDistance.set(11)
            minimumSsim.set(0.995)
        }
    }

    bundleMetadata {
        dependencyMetadata.set(OMIT)
        structuralMetadataEntryCount.set(16)
    }

    similarityCheck {
        baselineDirectory.set(rootProject.layout.projectDirectory.dir(".hardening/baselines"))
        minimumImprovementPoints.set(0.01)
    }

    deviceTest {
        serial.set(providers.gradleProperty("androidHardeningDeviceSerial"))
        applicationId.set(providers.gradleProperty("androidHardeningApplicationId"))
        launchActivity.set(providers.gradleProperty("androidHardeningLaunchActivity"))
    }

    existingPlugins {
        baselineFile.set(rootProject.layout.projectDirectory.file("legacy/legacy-plugin-baseline.json"))
        plugin("neutralLegacy") {
            pluginId.set("com.example.legacy")
            expectedVersion.set("1.0.0")
            configurationInputs.from(
                rootProject.layout.projectDirectory.file("gradle/libs.versions.toml"),
                layout.projectDirectory.file("build.gradle.kts"),
            )
            mappingPaths.from(layout.buildDirectory.file("outputs/mapping/demoQa/mapping.txt"))
        }
    }

    compatibility {
        autoMigrateLegacyState.set(true)
        migrationDescriptor.set(
            rootProject.layout.projectDirectory.file("hardening/portable-state-migration.json"),
        )
    }
}
```

不提供这三个可选 Gradle 属性时，设备、application ID 和启动 Activity 分别保持自动选择、从 Variant 解析和从 Manifest
解析的默认行为；提供属性时，显式值会覆盖对应的自动解析结果。

`ownership.module` 中的 source set 顺序也是优先级顺序，必须是已存在的 Android 生产 source set。自定义 `res.srcDir`
由 AGP public API 解析，但图片 glob 是模块相对路径。显式 `hardcodedReferences.includeGlobs` 必须实际匹配至少一个可审计的
生产文件，否则失败，防止拼错范围后静默放行。

## 图片、Bundle 元数据和契约保护

图片改写默认关闭：`images.formats(...)` 和至少一个 `include(...)` 都必须显式声明，且候选必须属于声明的自有生产资源。
`PNG`、`WEBP`、`JPEG` 是有效格式，排除优先于包含；旧 `webp { ... }` 会合并为 WebP 范围，保持 1.2.0 配置兼容。
默认 `LEGACY_PERCEPTUAL` 保留旧 PNG/WebP 策略。新增 `PIXEL_EXACT` 支持 PNG/WebP/JPEG 的格式转换，
要求尺寸、RGBA、渲染元数据和六种背景上的合成结果完全相同，不要求 pHash 变化。无法证明等价的对象保留并记录原因。

依赖/生成资源、外部命名资源、通知图标、动画、非 drawable 和 NinePatch 不会改写。每个转换候选必须保持宽高和逐采样
alpha；旧感知模式还须达到 SSIM 与源图 pHash 门槛，并且与普通 AAB 中任意可解码 PNG/WebP/JPEG 保持配置的最小 pHash 距离。报告记录
最近语料距离、排除原因以及 PNG/WebP/JPEG 分格式数量和字节覆盖率；总数量和总字节覆盖率都必须达到
`resources.bitmapDiversification.minimumCoverage`。

`bundle.dependencyMetadata` 默认 `PRESERVE`。`OMIT` 只移除精确路径
`BUNDLE-METADATA/com.android.tools.build.libraries/dependencies.pb`，不存在时报告 `ALREADY_ABSENT`；它不改 Gradle 依赖图、
坐标、版本或运行时代码。`bundle.structuralMetadataEntryCount` 默认 `0`，范围 `0..64`；启用后按 content salt、application ID、
源 AAB hash 和序号确定性生成 32 字节条目，只写入
`BUNDLE-METADATA/com.holin.android.hardening/structure/v1/`。插件会验证这两类 AAB 元数据都没有进入 universal APK。

Rewrite manifest 写出 Schema v2；Bundle plan 在启用新元数据设置或普通 AAB 含可解码图片语料时写出 v2，
未触发新字段的默认路径仍可写出 v1。两者兼容读取旧 Schema v1。图片范围、依赖元数据模式和结构条目数都进入配置
身份；修改后必须在审阅输入的基础上重新捕获 baseline，不能复用旧配置身份的证据。

R8 名称策略不会用“能编译”代替契约安全。审计会保留并报告 Gson/Bean/Serializable/ObjectBox/JNI/JavaScript 契约，
解析硬编码引用，并对未解析的自有反射或资源查找失败关闭。`preserveExactRules` 用于必须原样保留的已审阅规则；
`additionalRules` 是额外输入。不要通过宽泛 keep 规则隐藏未理解的外部契约。

## 任务表（示例 Variant `demoQa`）

每个 `targetVariants("...")` 都按同一规则生成任务；`demoQa` 的 task suffix 是 `DemoQa`。

从 1.4.1 起提供 `assemble<Variant>Hardening` 和 `bundle<Variant>Hardening`，可在 Android Studio 的 `other` 分组直接执行，
无需手动传入加固开关。入口在项目根目录启动隔离构建，保留调用方的 `-P` 属性，并仅覆盖 `androidHardening=true`；
APK 与 AAB 分别委托给当前模块的原有加固任务。AAB 入口不生成 APK。内部任务仍归属 `hardening`。
升级时移除消费项目中同名的自定义入口，改为使用插件提供的任务。

| 阶段 | 任务 | `androidHardening=false` | 作用/边界 |
|---|---|---|---|
| 直接 AAB 入口 | `bundleDemoQaHardening` | 隔离构建自动启用加固 | 产出已签名、已验证 hardened AAB；分组为 `other` |
| 直接 APK 入口 | `assembleDemoQaHardening` | 隔离构建自动启用加固 | 产出并验证已签名 universal APK；分组为 `other` |
| 准备 | `prepareHardeningDemoQa` | 直接调用失败并给出 opt-in | 锁定并准备映射、registry、seed 和配置身份 |
| 审计 | `auditHardeningDemoQa` | 直接调用失败 | 审计源码、运行时依赖、规则、外部契约和旧插件 |
| 验证 | `verifyHardeningDemoQa` | 直接调用失败 | 验证 AAB、R8 mapping continuity、Bean 字段与 Retrace |
| 归档 | `archiveHardeningDemoQa` | 直接调用失败 | 仅在验证通过后原子发布状态、AAB 和报告 |
| AAB 入口 | `hardeningBundleDemoQa` | 失败并打印同名 `-PandroidHardening=true` 命令 | 产出已签名、已验证 hardened AAB |
| APK 入口 | `hardeningAssembleDemoQa` | 失败并打印同名 opt-in 命令 | 产出并验证已签名 universal APK |
| Baseline | `captureHardeningBaselineDemoQa` | 直接调用失败 | 捕获不可变的普通/Hardening 自有 AAB/APK baseline；首次 compare 前显式运行一次 |
| 比较 | `compareHardeningDemoQa` | 直接调用失败 | 与 baseline 比较，强制相对改善 |
| 外部比较 | `compareExternalHardeningDemoQa` | 直接调用失败 | 使用 `-PandroidHardeningReferenceAab=reference/release.aab` 比较外部 AAB |
| Benchmark | `benchmarkHardeningDemoQa` | 直接调用失败 | `REPORT_ONLY` 生命周期标记；不会上传或执行设备操作 |
| Smoke | `smokeHardeningDemoQa` | 直接调用失败；即使启用也拒绝独立设备执行 | 只能由 `hardeningRunDemoQa` 授权 |
| Run | `hardeningRunDemoQa` | 失败并打印同名 opt-in 命令 | compare 通过后安装、启动、稳定 30 秒，再归档 |
| Hardened APK | `assembleHardeningDemoQaUniversalApk` | 内部任务不运行 | 从验证后的 AAB 生成、签名、zipalign 并验证 universal APK |
| Ordinary APK | `assembleOrdinaryDemoQaUniversalApk` | 内部任务不运行 | 仅供 baseline/similarity 的普通 universal APK |

普通 `assembleDemoQa`/`bundleDemoQa` 在关闭或开启属性但未请求 Hardening 入口时都不会获得 Hardening 任务依赖。不要把普通
APK/AAB 当作 Hardening 产物。插件也不会调用上传；上传必须在调用结束后，由消费方对已验证输出执行单独、明确授权的步骤。

## 产物、报告和状态

对 Variant 名 `demoQa`，小写 Variant 路径仍为 `demoQa`：

- `build/outputs/hardening/<variant>/<variant>-hardened.aab`
- `build/outputs/hardening/<variant>/<variant>-hardened-universal.apk`
- `build/outputs/hardening/<variant>/<variant>-ordinary-universal.apk`
- `build/reports/hardening/<variant>/audit.json`
- `build/reports/hardening/<variant>/bundle-verification.json`
- `build/hardening/<variant>/invocations/<invocation-id>/` 下的 `transformation-report.json` 与 `rewrite-manifest.json`
- `build/reports/hardening/<variant>/mapping-verification.json`
- `build/reports/hardening/<variant>/universal-apk-verification.json`
- `build/reports/hardening/<variant>/similarity-report.json` 和 `.md`
- `build/reports/hardening/<variant>/external-aab-similarity-report.json` 和 `.md`
- `build/hardening/<variant>/prepared-<invocation-id>/` 和 `build/hardening/<variant>/invocations/<invocation-id>/`
- `.hardening/mappings/<projectKey>/<variant>/current/`、`history/`、`quarantine/`、`locks/`
- `.hardening/baselines/<projectKey>/<variant>/v1/`

第一次没有旧 mapping 时，插件内部固定的 `RECREATE` 策略从 generation 0 建立新 lineage；没有历史 mapping 就没有连续性可继承，
不应把首次构建描述为“已证明跨版本稳定”。以后插件内部固定复用上一份有效映射作为 R8 `-applymapping` 输入，验证任务
逐符号检查 mapping continuity，并使用当前 R8 官方 Retrace 恢复类、方法和行号。损坏或身份不匹配的 current state 按内容哈希隔离；
已验证状态按 AAB 身份写入不可变 `history`。

阅读 Schema v2 `transformation-report.json` 时，先检查 `resources.images[]` 的 `status`、`reason`、尺寸、
`alphaPreserved`、`ssim`、`pHashDistance` 和 `nearestCorpusPHashDistance`，再核对 `imageFormatCoverage` 及总数量/字节
覆盖率；`bundle` 节记录 `dependencyMetadataMode`、`dependencyMetadataStatus`、原始 SHA-256 和新增结构路径。
`rewrite-manifest.json` 的 `PRESERVED`/`RENAMED`/`TRANSFORMED`/`REMOVED`/`ADDED` 描述每个输入/输出条目，不能将
`ADDED` 理解为运行时代码。

首次相似度比较前，先在审阅过的输入上运行 `captureHardeningBaselineDemoQa`。Baseline 与所有权和完整配置身份绑定；配置漂移、
错误 Variant 或不同输入不能冒充同一 baseline。默认 v1 强制“相对 baseline 至少改善 `minimumImprovementPoints`”；
`maximumOverallExclusive` 和 `maximumAabGrowth` 会报告，但 v1 强制它们的 enforce 开关为 `false`。分数不能证明检测器规避。
分数范围是 0 到 100，越低表示插件所定义的自有结构越不相似；相对 gate 要求每个受测维度都降低足够点数，而不是只看平均值。

## 可复现性、签名和设备

默认使用安全随机调用 salt：稳定 mapping/registry 可以复用，但 AAB/APK 内容会轮换。传入
`-PandroidHardeningFixedSeed=<non-secret-lab-seed>` 会固定派生身份，并允许相同源码、工具链、依赖、签名材料、配置、路径语义和
状态在干净目录中产生确定性包。Fixed seed 不是密钥，也不能抵消环境或输入差异；不要把测试 seed 作为生产秘密或安全控制。

插件内部固定复用目标 Variant 的签名材料。插件验证 hardened AAB、universal APK 和普通比较 APK 的
证书/签名关系；仓库和示例不提供 keystore 或凭据。`hardeningRunDemoQa` 在未指定 `deviceTest.serial` 时只会自动选择唯一
在线设备；零台或多台设备时失败。它从 Variant/合并 Manifest 解析 application ID 和 launcher activity，安装后观察 30 秒。

## 离线使用

先在联网、受控环境准备版本缓存和消费项目依赖，再断网运行：

```shell
./hardeningw --project-dir ./consumer -- \
  --offline :mobile:bundleDemoQaHardening
```

便携 ZIP 不包含 AGP/Kotlin，所以“已经解压 ZIP”不等于消费构建已完全离线。仓库维护者可使用
`prepareOfflineTestKitEnvironment`、`packageOfflineHardeningTestKit` 和 `verifyOfflineHardeningTestKit` 验证完整、checksum 固定的
离线矩阵。1.4.2 GitHub Release 不附带 Offline TestKit；消费方必须自行准备并校验 Gradle/AGP/Kotlin/AAPT2 与应用依赖，
不要让离线构建回退到未知宿主缓存或网络。

## 排障

- **提示 Hardening disabled**：打包时直接调用 `bundle<Variant>Hardening` 或 `assemble<Variant>Hardening`。原有 `hardeningBundle<Variant>`、`hardeningAssemble<Variant>` 和 `hardeningRun<Variant>` 仍需精确传入 `-PandroidHardening=true`。
- **找不到插件**：确认 `hardeningPluginRepo` 指向解压目录内的 `repository`，且 settings 没有 `includeBuild` 或远程 Hardening 仓库替代。
- **工具链 capability 缺失**：升级到提供所需 public API 的 AGP；不要绕过 probe 或改用 AGP 私有类。
- **所有权或图片 include 无匹配**：检查格式、模块相对 glob、自定义 source set/res root 和生产文件是否真实存在；没有可处理图片时移除 include，保持默认关闭。
- **图片 coverage 不足**：检查报告中的格式覆盖率、最近语料 pHash 距离和排除原因；不要降低 SSIM/pHash 门槛或强制改写失败关闭的资源。
- **Bundle 元数据配置失败**：`dependencyMetadata` 只接受 `PRESERVE`/`OMIT`，结构条目数只能是 `0..64`；不要用它们伪造依赖坐标或写入运行时模块路径。
- **未解析反射/Gson/JNI/JavaScript**：修复为可解析常量、添加精确外部契约规则，或把确实不归应用所有的包排除；不要把 fail-closed 改成猜测重命名。
- **mapping continuity/Retrace 失败**：保留失败报告和 `.hardening/mappings`，检查 R8 版本、旧 mapping、配置身份和隔离目录；不要手工覆盖 current/history。
- **baseline 缺失或身份不符**：在已审阅普通/Hardening 输入上重新明确捕获 baseline；不能复制别的项目/Variant baseline。
- **签名失败**：给目标 Variant 配置真实签名；不要把凭据或 keystore 提交到仓库。
- **设备选择失败**：只连接一台授权设备，或配置 `deviceTest.serial`；设备操作只从 `hardeningRun<Variant>` 进入。
- **相似度未改善**：阅读 JSON/Markdown 的自有条目贡献和增长数据。不要把调阈值当作反逆向或检测器规避证明。
