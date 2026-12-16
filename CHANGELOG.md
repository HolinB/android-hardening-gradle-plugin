# Android Hardening Gradle Plugin 1.5.9

- Upgrade generated junk code to the v3 design with varied method signatures and templates, reciprocal cross-class calls, lineage-derived names, fresh per-build method bodies and final-artifact reachability verification.
- Increase the default generated payload to 200 classes and 2,000 computation methods per selected variant. This comprises 192 ordinary classes and 8 disabled, non-exported Activities with 10 methods each. Runtime and helper classes are counted separately.
- Diversify eligible owned DEX methods with semantically verified branch layouts and opaque control-flow alternatives, while retaining the existing similarity and coverage gates.
- Keep explicit consumer `junkCode` counts unchanged. The new default changes configuration identity, so reviewed mapping and similarity baselines must be recaptured where required.

# Android Hardening Gradle Plugin 1.5.8

- Show the pinned baseline and both task lists on legacy task-name drift. Show the source path and both SHA-256 values on frozen-region drift, or the reason extraction failed.
- Add `generateHardeningLegacyBaselineCandidate<Variant>` to write a schema-v3 candidate and a field-level change report for an application migration. Release audits continue to use the application’s pinned file. See the [migration guide](docs/PLUGIN_GUIDE_1_5_8_ZH.md).
- Pin the license inventory to the 23 versioned runtime artifacts. Offline packaging now reproduces the launcher-pinned ZIP even when the Gradle cache lacks upstream POM metadata. See the [artifact hashes and verification](docs/RELEASE_1_5_8_VERIFICATION.md).

# Android Hardening Gradle Plugin 1.5.7

- Resolve and register the pinned WebP reader and writer through the plugin class loader, independently of ImageIO initialization order and the calling thread context loader.
- Check the active ImageIO registry and exact provider class identity on every lookup; repeated calls recover removed providers without rescanning the classpath or duplicating a provider.
- Share codec selection across pixel-exact processing, perceptual processing, dimension resizing and semantic verification. Preserve codec environment failures through resource and asset planning instead of reporting them as unsupported images.
- Keep webp-imageio as a runtime-only dependency. Update the local portable package, launcher, CI paths and consumer example to 1.5.7. See [upgrade and verification scope](docs/PLUGIN_GUIDE_1_5_7_ZH.md).

# Android Hardening Gradle Plugin 1.5.6

- Project resource-irrelevant ASM instruction origins to one unknown origin per interpreter, preserving value width, resource and container provenance, dynamic resource-name uncertainty and numeric-format proofs. This bounds unrelated source-set growth across dense exception edges without skipping dependency methods by package or size.
- Rank the existing 32 resource-free cache candidates by instruction count and exception-handler density, and raise each observation limit from 4,096 to 65,536 reads. Preserve invalidation when summaries change, resource-bearing observations occur or the capacity is exceeded.
- Check thread interruption during bytecode projection and emit per-pass duration, analyzed/reused method counts and dense-method progress with `--info`.
- Promote the verified local analysis fix to plugin version 1.5.6; update portable package names, CI artifact references and the neutral consumer example. See the [1.5.6 integration guide](docs/PLUGIN_GUIDE_1_5_6_ZH.md). Candidate application-build timings remain bound to their original artifacts and are not a controlled speedup benchmark.

# Android Hardening Gradle Plugin 1.5.5

- Generate exact generic ViewBinding reflection rules during existing code mapping, preserving concrete bindings, static `inflate` and the required generic hierarchy while allowing class renaming. Unproven raw/Object bindings fail before R8.
- Classify direct resource files, aliases, inline values and shrinker-removed entries independently; preserve legitimate non-file configurations and continue rejecting missing or malformed real inputs.
- Include resolved dependency consumer rules in naming decisions, including supported conditional Gson members, annotations and inheritance contracts. Keep durable mapping lineage.
- Add opt-in `runtimeProtection.adaptToastResourceCalls` and `runtimeProtection.images.adaptCodeReaders`, both defaulting to false. Prove owned-module R namespaces against current merged IDs and reject unresolved image readers, external dispatch and concrete drawable-type dependencies.
- Add invocation-bound `delivery-verification.json` for signed AAB/APK, mapping and report hashes. Authenticate final archived runtime strings across configurations, original image bytes and asset bytes; AAB-only reports explicitly exclude old APKs.
- Precompute immutable method facts while retaining ASM source propagation, closed receiver proofs and fixed-point convergence. Optional memoization, allocation and resolved-target narrowing experiments were rolled back without repeatable performance evidence. Performance evidence and device/business acceptance remain separate from source and contract verification.
- Stage local portable repositories under their version to preserve older candidate directories. See [1.5.5 integration guide](docs/PLUGIN_GUIDE_1_5_5_ZH.md).

- Avoid eager receiver-container unions and cache bounded read dependencies within one runtime analysis. Invalidate on missing or changed summaries, later container writes and capacity overflow; resource-reading methods retain full analysis. Fixed-input results and real-project build measurements are documented separately, with no claim of consistent full-build speedup. See [performance analysis](docs/HARDENING_BUILD_PERFORMANCE_2026_11_08_ZH.md) and [real-project validation](docs/HARDENING_REAL_PROJECT_VALIDATION_2026_11_09_ZH.md).

# Android Hardening Gradle Plugin 1.5.4

- Connect every generated computation method to Application construction through a guarded, bounded call tree. Preserve custom constructor bytecode with an inverse proof, retain exact R8 rules, and verify the Application-to-payload calls in delivered DEX. Generator version 2 records dispatcher metadata and call-injection evidence separately from payload counts.
- Generate isolated ASM classes, disabled Activities and Android resources by default for selected hardening builds through `junkCode`. Use lineage-based names, invocation-based content, exact keep rules and independent final AAB/APK verification. Ordinary builds remain unchanged; no JavaPoet or generated Java compilation is required. See [junk code generation](docs/junk-code-generation.md).
- Include the existing 1.5.3 runtime analysis and invocation cleanup implementation. Align Maven coordinates, portable package names, CI checks and consumer version references with 1.5.4.

# Android Hardening Gradle Plugin 1.5.3 (local)

- Preserve exact runtime analysis with adaptive sparse/dense origin snapshots, unchanged-merge reuse, shared argument summaries, lazy diagnostics, and Long member counts.
- Prove constant integer `String.format` calls using local argument arrays and per-slot resource-ID origins. Unknown formats, writes, escapes, and unsafe target-ID object callbacks remain rejected.
- Automatically clean invocation-owned prepared state, candidate bundle copies, and runtime scratch after all consumers finish. Keep final artifacts, necessary reports, durable state, explicit intermediate deliverables, and effective incremental caches.
- Recover interrupted invocation scratch only after validating ownership and obtaining an exclusive lease; retain uncertain legacy directories and report deletion failures for retry.
- Isolate cleanup services by complete module-path hashes, preserve atomic durable state writes, and avoid redundant transient metadata writes.
- Align local publication, current documentation, CI archive names, and existing test version literals with 1.5.3. This version includes the locally verified memory10 implementation; prior full-AAB evidence remains bound to that candidate.

# Android Hardening Gradle Plugin 1.5.2 (local)

- Add required, candidate, and explicitly excluded string groups while preserving legacy string coverage thresholds and configuration identity.
- Write complete reader and final resource diagnostics before policy failures, and add independent `checkHardening<Variant>RuntimeStrings` preflight tasks.
- Track resource IDs through supported arrays, lists, aliases, copies, fields, and packaged method calls; unknown consumers remain excluded.
- Add opt-in adaptation for TextView resource setters through the generated runtime bridge. XML, theme, alias, and unsupported framework readers retain their existing exclusion boundaries.
- Align documentation, existing TestKit version references, and CI archive names with 1.5.2. Offline TestKit archives remain local build outputs.

# Android Hardening Gradle Plugin 1.5.1 (local)

- Sanitize invalid macOS `DEVELOPER_DIR` values before every Git subprocess used by source and mapping analysis. A stale Xcode path now falls back to the installed command-line tools while valid developer directories remain unchanged.
- Keep genuine Git repository, ignore-rule, and configuration failures fail-closed with their original diagnostics.

# Android Hardening Gradle Plugin 1.5.0 (local)

- Repair inline resource ID, inherited reader, packaged dependency, and owned forwarding-reader analysis for runtime strings and assets. Unproven references remain excluded.
- Reuse the authenticated envelope and runtime bridge for opt-in owned PNG/WebP drawable XML inflation. Retain IDs/configurations/density and report unsupported readers, NinePatch, animation, Manifest/theme/system resources separately.
- Encrypt original asset/image bytes without a preceding encoding pass. Include the content salt directly in the encryption identity; preserve deterministic output for fixed inputs and salt.
- Add `runtimeProtection.images` with independent count/byte coverage. Disabled image policy retains the prior serialized configuration identity.
- Preserve Android Binder interface types when generating compiler mapping rules. This prevents class-string adaptation from rewriting SDK protocol descriptors after R8 inlines SDK calls into owned code, including Google Maps UI settings. The compiler compatibility rule does not change the user-rule configuration fingerprint.
- Keep layout/style restructuring, additional Manifest strategies, and Native metadata stripping outside this change.
- This is a separate local validation package. The published 1.4.2 launcher remains pinned to its existing release artifact.

# Android Hardening Gradle Plugin 1.4.2

Local delivery: 2026-10-12.

- 简化 `androidHardening` DSL：总开关和固定种子分别优先读取 `-PandroidHardening` 与
  `-PandroidHardeningFixedSeed`；旧属性保留为 deprecated fallback。
- 将 v1 的 mapping、命名、R8/源码/字符串/DEX、资源改名、契约、签名复用、Benchmark、旧插件兼容校验和设备观察策略收归插件内部固定策略，继续校验旧配置的唯一合法值并保持配置身份字段稳定。
- 增加 `targetVariants`、`proguardRules`、`existingPlugins`、`bundleMetadata`、`similarityCheck`、`deviceTest`、`dependencyProtection`、`nativeProtection`、`assetProtection` 和 `componentProtection` 语义别名；旧方法继续兼容并标记 deprecated。复杂 `ownership` 表达保持完整。
- `proguardRules(...)` 支持直接传入已有规则文件，同时保留详细配置块；`code` 的可调阈值继续开放，旧设备显式覆盖兼容保留。
- 相似度配置只需声明 baseline 目录和相对改善阈值；设备配置只需覆盖序列号、application ID 或启动 Activity，唯一设备选择、Variant/Manifest 回退和 30 秒观察由插件完成。
- 发布包、启动器、示例、文档和发布契约同步到 1.4.2；Nearish 使用新 DSL 别名验证任务注册和真实 Hardening 构建链。

Version 1.4.2 simplifies the consumer DSL while preserving the 1.4.1 task and artifact contract. The plugin now owns the
v1 fixed policies, reads `-PandroidHardening` and `-PandroidHardeningFixedSeed` first, and keeps the old properties as
deprecated compatibility fallbacks. Semantic aliases cover variants, ProGuard rules, existing plugins, bundle metadata,
similarity, device acceptance, dependencies, native libraries, assets, and components; the full ownership DSL remains.

---

# Android Hardening Gradle Plugin 1.4.1

Local delivery: 2026-10-12.

- 新增通用 `assemble<Variant>Hardening` 与 `bundle<Variant>Hardening` 入口，放在 Gradle/Android Studio 的 `other` 分组，与普通 assemble/bundle 入口同级。
- 新入口按所选 Variant 和所属模块启动隔离构建，自动传入 `androidHardening=true`，保留调用方其他项目属性；APK 和 AAB 使用各自的构建链，bundle 不生成 APK。
- 保留 `hardeningAssemble<Variant>` / `hardeningBundle<Variant>` 及内部 `hardening` 分组，兼容原有显式开关调用；新入口继续执行原有任务图混跑校验。
- 消费项目升级时应删除同名自定义入口，改为依赖插件提供的任务。分发版本、启动器、示例和 CI 产物名称同步为 1.4.1。

Version 1.4.1 adds ungrouped `assemble<Variant>Hardening` and `bundle<Variant>Hardening` tasks for every selected variant.
They enable hardening in isolated builds, preserve caller project properties, and target the owning module. Existing
explicit opt-in tasks and task graph validation remain compatible. Remove duplicate consumer-defined entries on upgrade.

---

# Android Hardening Gradle Plugin 1.4.0

Local delivery: 2026-09-29. No remote publication is performed by this change.

- 1.3.1: 分类相似度报告与经过 Release 处理链的派生 Debug APK。
- 1.3.2: 字符串、颜色和尺寸等资源逻辑名称的受控转换。
- 1.3.3: PNG/WebP/JPEG 像素完全保持模式及独立渲染校验。
- 1.3.4: 自有 assets 来源证明、图片/SFNT/JSON 格式等价转换。
- 1.3.5: 私有 Java Activity 引用闭合改名与旧组件别名兼容。
- 1.3.6: 可追踪 getString 和自有 AssetManager.open 场景的运行时适配。
- 1.3.7: 保持 Native 加载内容的格式转换、依赖来源清单及白名单纯 Java 工具类重定位。
- 1.3.8: 重复依赖输入去重、Kotlin metadata 保护、canonical mapping 逆向证明及图片校验性能优化；保留自有反射工厂创建的 ViewModel 泛型身份及构造函数，修复 R8 裁剪后私密媒体确认页启动崩溃。
- 1.4.0: 分发版本、启动器和示例同步；保留旧默认行为、旧综合相似度口径与状态连续性。支持无 Git 元数据的消费项目：在外部临时目录复用 Git 原生忽略规则，不向消费项目写入 `.git`；损坏的仓库仍明确失败。

新增策略均为显式启用。最小覆盖率参与构建门禁，无法证明安全或没有实际指纹收益的对象不会被计为有效转换。
图片文件差异不等于视觉差异，Native 文件差异不等于机器码差异。mapping 沿用独立交付约定。

See [controlled transformations](docs/controlled-transformations.md) for DSL, proof boundaries and applicability.

---

# Android Hardening Gradle Plugin 1.3.0

Release date: 2026-09-16

[中文](#中文) | [English](#english)

## 中文

### 更新内容

- 新增模块级 `ownership.module.images` DSL。可声明 `PNG`、`WEBP`、`JPEG` 格式以及模块相对的 include/exclude glob；旧 `webp` DSL 继续兼容。
- 扩大自有 PNG/WebP 的安全转换范围。转换必须保持宽高和逐采样 alpha，通过配置的 SSIM 与 pHash 门槛，并且不能与普通 AAB 图片语料中的任意图片形成过近的 pHash 匹配。
- 图片报告新增普通 AAB 图片语料数量、最近语料 pHash 距离、按格式的数量/字节覆盖率，以及明确的排除或失败关闭原因。
- 新增 `bundle.dependencyMetadata`，支持 `PRESERVE` 和 `OMIT`。`OMIT` 只删除精确路径 `BUNDLE-METADATA/com.android.tools.build.libraries/dependencies.pb`，不会修改 Gradle 依赖图、依赖坐标或版本。
- 新增 `bundle.structuralMetadataEntryCount`，允许 `0..64`。每个条目为 32 字节，确定性写入 `BUNDLE-METADATA/com.holin.android.hardening/structure/v1/`；插件验证这些 AAB 元数据不会进入 universal APK。
- Rewrite manifest 写出 Schema v2；Bundle plan 在启用新元数据设置或普通 AAB 含可解码图片语料时写出 v2，未触发新字段的默认路径仍可写出 v1。两者继续读取 Schema v1。新增图片范围与 Bundle 配置进入配置身份 hash，避免不同策略复用错误的 baseline 或状态。
- ZIP rewrite 清单新增受限的 `ADDED`/`REMOVED` 记录，继续拒绝重复条目、大小写冲突、路径穿越、签名路径、运行时模块路径和未声明改写。
- DEX 扰动在候选没有形成有效差异时使用确定性后备候选；所有候选均失败时保留原候选并失败关闭，不伪造覆盖率。

### 兼容性与默认行为

- 最低环境保持为 Gradle 8.10、AGP 8.8、JDK 17 和 Kotlin Android Plugin 2.3。
- `images` 默认没有格式和 include，`dependencyMetadata` 默认 `PRESERVE`，`structuralMetadataEntryCount` 默认 `0`。未启用新 DSL 的消费项目保持 1.2.0 的 AAB 元数据行为。
- `webp { ... }` 仍可使用，并会合并到新的图片范围；新项目建议使用 `images { formats(...) }`。
- `JPEG` 是有效的所有权格式。1.3.0 的最终 AAB 像素转换器覆盖 PNG/WebP；JPEG 在没有通过同等语义验证的安全转换路径时标记为不适用并参与覆盖率门槛，不会被强制改写。
- Schema v2 读取器兼容旧 Schema v1；只接受 v1 固定字段的外部消费者需要先升级，再读取 1.3.0 报告。
- 新选项不改变 Manifest 组件声明。`OMIT` 不改变运行时依赖，结构条目只属于 AAB 元数据。

### 从 1.2.0 升级

1. 从本 Release 下载 `hardening-gradle-plugin-1.3.0-portable-maven.zip` 和同名 `.sha256`，先校验外层 SHA-256，再校验 ZIP 内 `SHA256SUMS`。
2. 将根插件版本改为 `1.3.0`，继续把 `-PhardeningPluginRepo` 指向解压后的 `repository`；不要使用 `includeBuild` 替代正式二进制消费。
3. 保留现有 `webp` 配置，或逐模块迁移到显式 `images` 格式和 glob。先从小范围开始，检查未命中、排除原因以及数量/字节覆盖率。
4. 仅在确实不需要 AAB 依赖元数据时启用 `dependencyMetadata.set(OMIT)`；仅在需要 AAB 结构元数据时设置 `structuralMetadataEntryCount`。
5. 新配置会改变配置身份。审阅输入后重新运行 `captureHardeningBaseline<Variant>`，不要复制其他项目、Variant 或旧配置的 baseline。
6. 分别运行普通构建和 `hardeningBundle<Variant>`，检查 mapping continuity、Retrace、bundle verification、rewrite manifest、图片证据和 universal APK 隔离结果。设备运行兼容性仍需通过单独授权的 `hardeningRun<Variant>` 或消费项目自己的测试验证。

### 已知限制

- 插件只处理显式声明的自有模块、生产 source set 和图片范围；依赖、生成资源、外部命名资源、通知图标、动画和 NinePatch 继续失败关闭。
- 图片候选无法同时满足尺寸、alpha、SSIM、源图 pHash、普通 AAB 语料 pHash 和增长约束时，构建会报告原因并按覆盖率门槛决定是否失败，不会降低阈值或强制改图。
- `dependencies.pb` 和结构条目是 AAB 打包元数据，不会替换依赖治理、SBOM、运行时兼容测试或商店验证。
- 编译、TestKit、Bundletool、签名和 universal APK 验证不等同于真实设备运行验证。
- 相似度报告只描述插件定义的静态模型；本版本不承诺规避或通过任何未知第三方查重、风控、商店审核或安全检测系统。

### 发布验证范围

- Gradle Wrapper 完整性、环境检查、单元测试、functional TestKit、portable Maven ZIP 验证和 Offline TestKit 矩阵。
- portable ZIP 连续两次强制构建逐字节一致；外层 sidecar、内部 `SHA256SUMS`、ZIP 安全和敏感内容扫描通过。
- 使用最终 portable repository 完成 reference-application Release AAB 生产构建检查；未安装应用、未运行设备测试、未上传应用。

本 Release 只提供以下两个资产，不发布 Offline TestKit，不发布到 Maven Central 或 Gradle Plugin Portal：

- `hardening-gradle-plugin-1.3.0-portable-maven.zip`
- `hardening-gradle-plugin-1.3.0-portable-maven.zip.sha256`

## English

### Changes

- Added the module-scoped `ownership.module.images` DSL. It accepts `PNG`, `WEBP`, and `JPEG` formats plus module-relative include/exclude globs; the legacy `webp` DSL remains compatible.
- Expanded safe transformation coverage for owned PNG/WebP images. A transformed candidate must preserve dimensions and every alpha sample, pass the configured SSIM and pHash thresholds, and remain outside the pHash threshold of every image in the ordinary AAB corpus.
- Image reports now include ordinary-corpus size, nearest-corpus pHash distance, count/byte coverage by format, and explicit exclusion or fail-closed reasons.
- Added `bundle.dependencyMetadata` with `PRESERVE` and `OMIT`. `OMIT` removes only `BUNDLE-METADATA/com.android.tools.build.libraries/dependencies.pb`; it does not alter the Gradle dependency graph, coordinates, or versions.
- Added `bundle.structuralMetadataEntryCount` with a `0..64` range. Each deterministic 32-byte entry is written below `BUNDLE-METADATA/com.holin.android.hardening/structure/v1/`; the plugin verifies that this AAB-only metadata is absent from the universal APK.
- Rewrite manifests write Schema v2. Bundle plans write v2 when new metadata settings are enabled or the ordinary AAB has a decodable image corpus; the default path without new fields may still write v1. Both retain Schema v1 readers. Image scope and Bundle settings participate in configuration identity so incompatible baselines or state cannot be reused silently.
- ZIP rewrite manifests now record tightly restricted `ADDED` and `REMOVED` actions while continuing to reject duplicates, case collisions, traversal, signature paths, runtime-module paths, and undeclared rewrites.
- DEX diversification tries deterministic fallback candidates when a candidate produces no effective difference. If all candidates fail, it retains the original candidate and fails closed instead of claiming false coverage.

### Compatibility and defaults

- Minimum versions remain Gradle 8.10, AGP 8.8, JDK 17, and Kotlin Android Plugin 2.3.
- `images` has no formats or includes by default, `dependencyMetadata` defaults to `PRESERVE`, and `structuralMetadataEntryCount` defaults to `0`. Consumers that do not enable the new DSL retain the 1.2.0 AAB metadata behavior.
- `webp { ... }` remains supported and is merged into the new image scope. New configurations should prefer `images { formats(...) }`.
- `JPEG` is a valid ownership format. The 1.3.0 final-AAB pixel transformers cover PNG/WebP; a JPEG without an equivalently verified safe transformation path is reported as ineligible and participates in the coverage gate rather than being rewritten forcibly.
- Schema v2 readers accept prior Schema v1 data. External consumers hard-coded to the v1 field set must be upgraded before consuming 1.3.0 reports.
- The new settings do not change Manifest component declarations. `OMIT` does not change runtime dependencies, and structural entries remain AAB-only metadata.

### Upgrade from 1.2.0

1. Download `hardening-gradle-plugin-1.3.0-portable-maven.zip` and its `.sha256` from this Release. Verify the outer SHA-256 and then the archive's internal `SHA256SUMS`.
2. Change the root plugin version to `1.3.0` and keep `-PhardeningPluginRepo` pointed at the extracted `repository`; do not substitute `includeBuild` for the released binary.
3. Keep the existing `webp` block or migrate module by module to explicit `images` formats and globs. Start narrowly and review unmatched paths, exclusion reasons, and both count and byte coverage.
4. Enable `dependencyMetadata.set(OMIT)` only when the AAB dependency metadata is intentionally unnecessary. Set `structuralMetadataEntryCount` only when AAB structural metadata is required.
5. New settings change configuration identity. After reviewing the inputs, rerun `captureHardeningBaseline<Variant>`; never copy a baseline from another project, variant, or configuration.
6. Run the ordinary build and `hardeningBundle<Variant>` separately. Review mapping continuity, Retrace, bundle verification, rewrite manifest, image evidence, and universal-APK isolation. Runtime compatibility still requires a separately authorized `hardeningRun<Variant>` or the consumer's own device tests.

### Known limitations

- Only explicitly owned modules, production source sets, and image scopes are handled. Dependencies, generated resources, externally named resources, notification icons, animations, and NinePatch remain fail closed.
- If an image cannot satisfy dimensions, alpha, SSIM, source-image pHash, ordinary-corpus pHash, and growth limits together, the report records the reason and the configured coverage gate decides the build. Thresholds are not weakened and the image is not forced through.
- `dependencies.pb` and structural entries are AAB packaging metadata. They do not replace dependency governance, SBOMs, runtime compatibility tests, or store validation.
- Compilation, TestKit, Bundletool, signing, and universal-APK checks are not device runtime validation.
- Similarity reports describe only the plugin's static model. This release makes no promise about bypassing or satisfying unknown third-party similarity, risk, store-review, or security systems.

### Release verification scope

- Gradle Wrapper integrity, environment checks, unit tests, functional TestKit, portable Maven ZIP verification, and the Offline TestKit matrix.
- Two forced portable ZIP builds were required to be byte-identical, with the outer sidecar, internal `SHA256SUMS`, ZIP safety checks, and sensitive-content scan all passing.
- A reference-application Release AAB production build was checked against the final portable repository. No app was installed, no device test was run, and no app artifact was uploaded.

This Release contains only the following two assets. The Offline TestKit is not published, and nothing is published to Maven Central or the Gradle Plugin Portal:

- `hardening-gradle-plugin-1.3.0-portable-maven.zip`
- `hardening-gradle-plugin-1.3.0-portable-maven.zip.sha256`
