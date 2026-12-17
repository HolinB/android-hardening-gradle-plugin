# Android Hardening Gradle Plugin 1.5.9 使用手册

本文按 1.5.9 当前公开 DSL 和源码默认值编写，覆盖配置项、默认值、允许范围、配置效果、任务入口和主要报告。插件以 Android Application 的 Variant 为入口。它只处理显式选择的 Variant，以及 `ownership` 明确声明的生产代码和资源。

安装、portable Maven 仓库、`hardeningw`、完整示例和任务表也见 [README](../README.md)。1.5.9 的变更摘要见 [升级说明](PLUGIN_GUIDE_1_5_9_ZH.md)。

## 1. 使用前提

插件仓库 README 列出了消费项目所需的 Gradle、AGP、JDK、Kotlin Android Plugin 和 Android SDK 条件。版本达到最低要求后，插件还会探测 AGP public API 能力。消费项目应使用自己的 Gradle Wrapper，并从已校验的 1.5.9 portable Maven 仓库解析插件。

插件应用到 Android Application 模块。`projectKey`、至少一个目标 Variant、至少一个所有权模块、有效签名配置，以及实际应用的旧插件与对应 baseline，都是完整 Hardening 流程的配置输入。插件不会猜测这些信息。

普通 Android `assemble`、`bundle` 构建不会因为应用插件而自动进入 Hardening 流程。下列包装任务会自行启用 Hardening。

```shell
./gradlew :mobile:bundleDemoQaHardening
./gradlew :mobile:assembleDemoQaHardening
```

直接运行 `hardeningBundleDemoQa`、`hardeningAssembleDemoQa`、`hardeningRunDemoQa`、审计、验证、baseline 或比较任务时，需传入 `-PandroidHardening=true`。`-PandroidHardening=false` 优先于 DSL 中已废弃的 `enabled` 回退值。旧 DSL `enabled.set(true)` 只在未设置项目属性时作为兼容回退。

## 2. 配置形态与数值约定

所有 DSL 配置位于消费项目 Application 模块的 `androidHardening { ... }` 块中。推荐使用下文标出的新入口。Gradle `Property` 使用 `.set(value)`，集合可用 `.add(...)`、`.addAll(...)` 或 `.set(...)`，文件输入使用 `.from(...)`。

覆盖率、相似度分数和比例字段使用小数。`0.75` 表示 75%。覆盖率 `0.0` 表示不设最低比例门槛，但不会令未证明安全的对象自动通过转换。每个覆盖率字段有自己的候选集合、分母和失败条件，见第 14 节。

标记为“固定”的字段保留是为了读取旧配置或维持 DSL 兼容。1.5.9 校验要求它们保持列出的值。改成其他值会在 Hardening 配置校验时失败。未标记为固定的字段才是本版本可调配置。

## 3. 项目、开关、Variant 与所有权

### `androidHardening` 顶层字段

| 配置 | 默认值 | 范围与作用 |
|---|---|---|
| `enabled` | `false`，已废弃 | 兼容回退总开关。优先使用 `-PandroidHardening=true` 或 Hardening 包装任务。项目属性存在时覆盖本字段。 |
| `projectKey` | 必填 | 只允许小写字母、数字、点、下划线和连字符，且首字符须为小写字母或数字，正则为 `[a-z0-9][a-z0-9._-]*`。它参与状态路径、派生身份和 baseline 分区。不同项目应使用不同 key。 |
| `variants.included` | 空集合 | 至少包含一个 Variant。名称正则为 `[A-Za-z][A-Za-z0-9]*`。仅为选中 Variant 注册并执行对应 Hardening 流程。 |
| `targetVariants("demoQa", ...)` | 无 | `variants.included` 的推荐快捷方法。每个 Variant 分别生成自己的类数、方法数、映射、AAB/APK 和报告。 |

`variants { include("demoQa") }` 是兼容入口。`variants { ... }` 本身已废弃，建议改用 `targetVariants(...)`。

### `ownership`

所有权是可改写输入的边界。依赖、测试源码、生成目录和显式排除的包不因位于同一工程而自动变成自有业务代码。必须至少声明一个 Android Application 工程中的 Android 模块。

| 配置 | 默认值 | 范围与作用 |
|---|---|---|
| `ownership.modules` | 空映射 | 映射键为 Gradle 项目路径，格式为 `:` 开头、各级段名只含字母、数字、下划线、点或连字符。值是 source set 名集合。可直接使用 `modules.put(":mobile", setOf("main"))`，或使用 `module(":mobile") { ... }` 关联 Manifest 和图片范围。重复声明同一路径会失败。 |
| `module(...).sourceSets` | 空集合 | 必须列出该 Android 模块中实际存在的生产 source set。名称以字母开头，后续只允许字母、数字和下划线。名称按驼峰边界切分后不能含 `build`、`generated`、`test` 段。source set 的声明顺序参与优先级。 |
| `module(...).manifestFiles` | 空文件集合 | 额外 Manifest 文件输入。文件必须在仓库边界内，供审计和组件分析使用。 |
| `ownership.generatedPackagePrefixes` | 空集合 | 声明项目中生成代码的包名前缀，供归属和审计分类使用。每段包名以字母或下划线开头，后续只允许字母、数字和下划线，例如 `com.example.generated`。 |
| `ownership.excludedPackagePrefixes` | 空集合 | 从自有代码处理范围排除包前缀，使用相同的 Java/Kotlin 包名格式。排除范围不参与受保护代码变换和自有代码相似度分析。 |
| `ownership.hardcodedReferences.kinds` | 所有类型 | 可选 `CLASS_NAME`、`MEMBER_NAME`、`RESOURCE_NAME`、`ROUTE`、`URI`、`URL`、`FILE_NAME`，决定硬编码字符串审计的类别。 |
| `includeGlobs` | `**/*.kt`、`**/*.java`、`**/*.xml` | 扫描模块生产源码的 glob。显式设置后，每个 include pattern 都必须命中可审计文件，否则配置失败。 |
| `excludeGlobs` | `**/test/**`、`**/androidTest/**` | 从硬编码引用扫描中排除路径。排除优先于包含。 |
| `failOnUnresolvedOwnedReference` | `true` | 遇到无法解析的自有硬编码引用时令审计失败。设为 `false` 会让未解析引用不再作为失败门槛，审计报告仍用于定位问题。 |

`hardcodedReferences` 的默认 `kinds` 会检查类名、成员名、资源名、路由、URI、URL 和文件名。解析不出的自有反射或资源查找按失败关闭策略处理。外部契约被保留并报告，插件不会猜测性重命名。

`ownership.module(path) { ... }` 用于逐模块声明 source set、Manifest 和资源范围。一个模块内可用 `images { include(...)、exclude(...)、formats(...) }` 声明 PNG/WebP/JPEG 图片范围，也可用旧 `webp { include(...)、exclude(...) }` 只声明 WebP 范围。`hardcodedReferences { ... }` 单独控制源码 glob 和引用类别。所有 glob 均按对应配置表说明的模块或资源相对路径解释。

### 单模块图片范围

`module(":mobile")` 下的 `images` 和旧 `webp` 范围都使用相对模块目录的路径 glob。排除优先于包含。只有显式声明格式及至少一个 include 的图片范围才会被纳入受控转换。

| 配置 | 默认值 | 范围与作用 |
|---|---|---|
| `module(...).images.includes` | 空列表 | 图片候选路径 glob，例如 `src/main/res/drawable/**/*.png`。 |
| `module(...).images.excludes` | 空列表 | 图片排除 glob，例如 NinePatch 或必须保持原样的目录。 |
| `module(...).images.formats` | 空集合 | 可选 `PNG`、`WEBP`、`JPEG`。增加格式会扩大匹配范围，不会改变资源的语义验证标准。 |
| `module(...).webp.includes` | 空列表 | 旧版 WebP 转换范围，兼容现有 DSL。 |
| `module(...).webp.excludes` | 空列表 | 旧版 WebP 排除范围。 |

示例见 README 的完整 `androidHardening` 配置块。图像资源转换默认只处理可证明等价的输入。资源 ID 保持不变。依赖资源、生成资源、外部命名资源、通知图标、动画和 NinePatch 等保护性排除项不会被强制改写。

## 4. ProGuard/R8 规则

推荐使用 `proguardRules`。旧 `rules { ... }` 配置块继续可用。

| 配置 | 默认值 | 作用 |
|---|---|---|
| `proguardRules("file.pro")` | 空 | 便捷参数形式，将文件加入 `rules.sourceFiles`。可传多个文件。 |
| `sourceFiles` | 空文件集合 | 消费项目现有 R8/ProGuard 规则输入，参与 Hardening 的规则分析与合并。 |
| `preserveExactRules` | 空文件集合 | 按审阅结果原样保留的精确规则。只放确实需要保持原文的规则。 |
| `additionalRules` | 空文件集合 | 作为额外输入加入的规则。 |

配置项本身没有内置文件数量上限。路径须指向消费项目的真实规则文件。宽泛 `keep` 规则会影响 R8 删除和重命名范围，因此不应用来掩盖未解析的反射、序列化、JNI 或外部调用契约。

## 5. Mapping、固定种子与命名

### `mapping`

| 配置 | 默认值 | 范围与作用 |
|---|---|---|
| `storeDirectory` | Application 模块的 `.hardening/mappings` | Mapping lineage、当前状态、历史记录、隔离区和锁文件的目录。可设置为仓库内共享目录。多模块并发时所有任务应指向同一份预期状态目录。 |
| `reusePrevious` | `true`，固定 | 复用上一份有效 mapping，维持跨构建映射连续性。1.5.9 只接受 `true`。 |
| `missingPolicy` | `RECREATE`，固定 | 缺少当前状态时重新建立 lineage。1.5.9 只接受 `RECREATE`。首次创建不代表已证明跨版本连续。 |
| `keepHistory` | `true`，固定 | 将验证通过的状态按产物身份保存为不可变历史。1.5.9 只接受 `true`。 |
| `quarantineInvalid` | `true`，固定 | 将损坏或配置身份不符的当前状态隔离，而不是把它当成有效 mapping。1.5.9 只接受 `true`。 |
| `lockTimeoutSeconds` | `60` 秒 | 必须是正整数。增大只延长并发状态锁等待时间，不会延长构建阶段或设备稳定观察时间。 |

### `reproducibility`

默认采用安全随机的每次构建 salt。通过 `-PandroidHardeningFixedSeed=<seed>` 固定派生身份。固定种子不得为空白。相同 seed 也只有在源码、Variant、完整配置、工具链、依赖、签名材料和路径语义等输入一致时才可能复现相同产物。seed 会先做 SHA-256 派生，不以原文写入生成报告。

`reproducibility.fixedSeed.set(...)` 已废弃，仅在未提供 `androidHardeningFixedSeed` 项目属性时作为兼容回退。固定 seed 不是密钥。

### `naming`

下列字段在 1.5.9 都是兼容固定值。

| 配置 | 固定值 | 影响 |
|---|---|---|
| `strategy` | `TYPED_PSEUDOWORDS` | 自有类、成员、包和资源名称使用按符号类别组织的伪词命名。 |
| `renamePackages` | `true` | 自有包名进入重命名处理。 |
| `reuseAcrossBuilds` | `true` | 复用稳定命名 registry，配合 mapping lineage 保持已知映射。 |

改变这些值会导致校验失败。名称生成的稳定性受 project key、Variant、配置身份和 mapping 状态共同影响。

## 6. R8 代码处理与 DEX 多样化

### 固定代码策略

| 配置 | 固定值 | 影响 |
|---|---|---|
| `code.engine` | `R8` | 使用消费项目 R8 处理流程。 |
| `preserveLineNumbers` | `true` | 保留行号映射能力，用于 Retrace。 |
| `sourceFileMode` | `PSEUDONYMIZE` | 处理产物中的源码文件名标识。 |
| `stringFog` | `PRESERVE_CURRENT` | 保持当前字符串处理策略。它不会单独开启新的全局字符串加密模式。 |
| `code.diversification.mode` | `DEX` | 在最终 DEX 中尝试安全的布局多样化。 |
| `contentSalt` | `FRESH_PER_BUILD` | 默认每次构建派生新内容 salt。固定种子可使派生过程可复现。 |

上述字段已废弃或固定。若写入其他值，插件会拒绝该配置。

### `code.diversification`

| 配置 | 默认值 | 允许值与效果 |
|---|---:|---|
| `minimumCoverage` | `0.50` | `0.0..1.0`。要求达到门槛的 eligible 方法覆盖率和指令覆盖率都不低于该值。增大后，更多符合条件的自有 DEX 结构必须成功改写，否则候选结果会被拒绝。设为 `0.0` 只取消比例下限，仍须至少有一个方法改写或 class-access 兼容改写成功。 |
| `minimumSimHashDistance` | `4` | `0..64`。候选指令布局与原布局的 SimHash 最小汉明距离。提高数值会筛掉更多结构相似的候选，可能降低成功改写覆盖率并导致门槛失败。 |
| `maximumGrowth` | `0.05` | `0.0..1.0`，表示 DEX 输出大小增长比例上限。默认相当于 5%。 |
| `enforceMaximumGrowth` | `false` | 默认关闭增长硬门槛。为 `false` 时优先搜索可通过相似度检查的布局；为 `true` 时按 `maximumGrowth` 约束输出字节数，并采用预算分配路径，可能减少改写数量。 |

多样化只作用于满足内部安全条件的自有 DEX 方法。当前布局搜索面向含 12 至 4,096 条指令的方法。构造方法、协程状态机、同步方法、外部契约等按安全规则排除。最终业务相似度应查看 owned `CODE_METHODS` 和 `LONG_METHODS` 报告维度，不能用 JunkCode 方法数代替。

更细的 DEX 候选布局、相似度筛选及结果核验见 [垃圾代码与 DEX 生成说明](junk-code-generation.md)。

## 7. JunkCode v3

JunkCode 在选中的每个 Hardening Variant 中单独生成。普通构建和独立运行时字符串预检不会接入这些 payload。默认每个选定 Variant 有 192 个普通类、8 个禁用且不导出的 Activity，共 200 个 payload 类，每类 10 个计算方法，共 2,000 个计算方法。构造、生命周期、入口和辅助方法另计。

| 配置 | 默认值 | 允许范围和影响 |
|---|---:|---|
| `enabled` | `true` | `true` 生成，`false` 在 Hardening 构建中关闭。 |
| `packageCount` | `4` | 非负整数。生成类总数大于零时必须大于零。它表示生成类所分布的包数量，不会把 `classCount` 或 `activityCount` 再乘以该数。 |
| `classCount` | `192` | 非负整数，普通 payload 类总数。与 `activityCount` 相加后才是 payload 类总数。 |
| `activityCount` | `8` | 非负整数，额外生成的 Activity 类数，同时每个 Activity 生成一个布局。不得超过 Android 单资源类型 65,535 条目的限制。 |
| `methodCountPerClass` | `10` | 非负整数，每个普通类和 Activity 的计算方法数，不包含构造方法和 Activity 生命周期方法。上限为 65,533 个方法/类，并受总方法数整数溢出检查限制。 |
| `drawableCount` | `40` | 非负整数，生成 drawable 数量，上限 65,535。 |
| `stringCount` | `40` | 非负整数，生成 string 数量，上限 65,535。 |

所有计数都是“每个 Variant”的总数，而不是每个包的数量。类数等于 `classCount + activityCount`。计算方法目标数等于 `(classCount + activityCount) × methodCountPerClass`。默认因此为 200 个 payload 类和 2,000 个计算方法，另有 8 个 layout、40 个 drawable、40 个 string，以及运行入口和可能的辅助类。配置值为零时可以不生成对应类别；只要生成任何类，`packageCount` 就不能为零。负数、计数溢出、单类方法数越界或资源类型条目超限会立即失败。

增加类数会大致线性增加 payload 类、R8 处理量、DEX 条目和安装工作量。增加每类方法数会按“类数乘方法数”放大计算方法总数，并增加应用启动时的同步计算量。增加 Activity 会额外增加对应布局和 Manifest 声明，但生成 Activity 默认 disabled、not exported，不会被自动启动。图片和字符串数量分别增加对应资源条目。

生成调用在 Application 构造成功返回前触发，每个应用类加载器通常执行一轮，运行在启动线程。生成代码不执行 I/O、不建线程、不写日志、不调用业务回调。使用固定 seed 时可复现派生内容；默认每次构建的调用 salt 会轮换方法体、调用关系、资源颜色和文本值。v3 支持多种方法签名、算术表达式和代码块模板，允许受限的跨类双向引用。默认详细模板和最终调用链核验见[生成说明](junk-code-generation.md)。

JunkCode 与自有业务代码分开。生成类不进入业务 ownership、业务命名 registry、受保护代码覆盖率或现有 owned-code 相似度评分。配置变更可能改变完整配置身份，需要重新审阅并采集相应 baseline。

## 8. 资源配置

### `resources` 固定资源命名策略

| 配置 | 固定值 | 影响 |
|---|---|---|
| `mode` | `RENAME_AND_AUDIT` | 重命名并审计受支持的自有资源。 |
| `renameLayouts` | `true` | 布局资源名参与重命名。 |
| `renameDrawables` | `true` | drawable 资源名参与重命名。 |
| `renameStyles` | `true` | style 资源名参与重命名。 |
| `preserveResourceIds` | `true` | 保持资源 ID。 |
| `reuseNamesAcrossBuilds` | `true` | 重用稳定资源名称映射。 |
| `styleHashPolicy` | `RESOURCE_TABLE_ONLY` | 仅按资源表策略处理 style 内容。 |

这些字段已废弃，其他值不受 1.5.9 支持。资源名称可以变化，资源 ID 保持原值。插件会排除未声明自有、动态查找不明确或与外部契约关联的资源。

### `resources.values`

| 配置 | 默认值 | 范围与影响 |
|---|---|---|
| `enabled` | `false` | 开启自有 values 资源逻辑名称转换。 |
| `includes` | `string/*`、`color/*`、`dimen/*` | resource type/name glob。支持的类型为 string、color、dimen。只能使用相应类型路径，名称支持字母、数字、下划线以及 `*`、`?`。 |
| `excludes` | 空集合 | 匹配后排除，优先于 includes。 |
| `minimumCoverage` | `0.0` | `0.0..1.0`。门槛作用于选中 values 项中可证明可重命名的比例。增加后，无法证明安全而被保留的项更容易导致任务失败。 |

值资源转换主要改变逻辑名称，保留资源 ID 与内容语义。报告中的 scoped、eligible、planned rename 字段可用于核对分母和结果。

### `resources.bitmapDiversification`

| 配置 | 默认值 | 允许值与影响 |
|---|---:|---|
| `mode` | `LEGACY_PERCEPTUAL` | 可选 `LEGACY_PERCEPTUAL` 或 `PIXEL_EXACT`。前者采用感知距离门槛，后者要求像素渲染严格等价。 |
| `safeOnly` | `true`，固定 | 只接受安全策略已证明的候选。1.5.9 只接受 `true`。 |
| `minimumCoverage` | `0.90` | `0.0..1.0`。转换候选必须同时满足总数量覆盖率和总字节覆盖率。数值越高，失败关闭的资源越可能令构建失败。 |
| `minimumPHashDistance` | `11` | 感知模式为 `11..64`，要求候选和 AAB 中图片语料达到配置的 pHash 距离。数值越高筛选越严。`PIXEL_EXACT` 必须为 `0`。 |
| `minimumSsim` | `0.995` | `0.0..1.0`，候选相对源图的最低结构相似度。数值越接近 `1.0`，视觉差异上限越小。`PIXEL_EXACT` 必须恰为 `1.0`。 |

`PIXEL_EXACT` 支持 PNG、WebP、JPEG 的像素级安全转换。对感知模式，尺寸、RGBA 和渲染元数据依然受校验。任何候选无法达到安全或距离门槛时都会保留并写出原因。转换会检查数量和字节两类覆盖率。

## 9. 运行时字符串、资源图片和资产

运行时字符串配置较多，独立说明记录了候选、required、排除、读取器支持、预检、最终 AAB 核验和报告字段。此处列出完整配置字段和核心含义。

### `runtimeProtection`

| 配置 | 默认值 | 范围与影响 |
|---|---|---|
| `strings` | 空集合 | 旧版直接指定的 string 资源名集合。只有此集合受 `minimumStringCoverage` 比例门槛控制。所有字符串名集合中的名称须匹配 `[a-z][a-z0-9_]*`。 |
| `minimumStringCoverage` | `0.0` | `0.0..1.0`。仅计算 `strings` 集合中成功闭合读取器并进入保护流程的名称数 / `strings` 名称数。提高会要求更多旧式直接指定的字符串通过读取器和资源检查。`requiredStrings` 逐项强制成功，`candidateStrings` 未保护只报告，不参与此比例门槛。 |
| `requiredStrings` | 空集合 | 必须成功的字符串名称集合。缺少任意 required 项都会失败，不由 coverage 平均值抵消。名称须匹配 `[a-z][a-z0-9_]*`。 |
| `candidateStrings` | 空集合 | 可选候选项。候选未保护时报告为候选问题，不等价于 required 项。名称须匹配 `[a-z][a-z0-9_]*`。 |
| `excludedStrings` | 空映射 | `资源名 -> 排除原因` 映射。资源名须匹配 `[a-z][a-z0-9_]*`，原因不能为空白。所有 `strings`、`requiredStrings`、`candidateStrings` 和 `excludedStrings` 资源名之间不能重复。显式排除从保护候选中移除并在报告中记录。 |
| `adaptTextViewResourceSetters` | `false` | 是否适配已识别的 TextView 资源 setter 调用，以闭合字符串读取器路径。启用后只影响已识别的安全调用形式。 |
| `adaptToastResourceCalls` | `false` | 是否适配已识别的 Toast 资源读取调用。启用后会扩大字节码读取器分析和转换范围。 |
| `assetPaths` | 空集合 | 要求检查的仓库自有 asset 相对路径，需指向实际 Bundle `assets/` 下的路径。不能以 `/` 开始，不能使用反斜杠、空路径段、`.` 或 `..`。设置该项时必须同时提供 `assetReaders`。 |
| `assetReaders` | 空集合 | 自定义 asset 读取方法标识，格式为 `internal/Class#method(descriptor)`，用于运行时资产读取闭包分析。需对应真实、可证明的调用链。 |
| `minimumAssetCoverage` | `0.0` | 属性校验范围为 `0.0..1.0`。当前实现将它作为开关判断。精确为 `0.0` 时不因 asset 读取闭包失败而拒绝，任意大于 `0.0` 的值都会要求配置的 `assetPaths` 与读取器闭包证明成功。没有 asset 路径或无法闭合时会失败。中间数值不表示连续百分比，和字符串 coverage 分开处理。 |

### `runtimeProtection.images`

| 配置 | 默认值 | 范围与影响 |
|---|---|---|
| `enabled` | `false` | 启用选中 drawable 图片资源的运行时图片保护。 |
| `includes` | `drawable/*` | drawable 资源路径 glob。必须保留至少一个 include pattern。 |
| `excludes` | 空集合 | 排除对应图片候选。 |
| `minimumCoverage` | `0.0` | `0.0..1.0`。成功处理的选中图片需同时达到数量覆盖率和字节覆盖率。提高后，无法证明等价的图片更可能使门槛失败。 |
| `adaptCodeReaders` | `false` | 是否适配已识别的代码读取器。开启会影响源码字节码适配范围，必须结合 `runtime-readers.json` 审阅。 |

运行时图像策略由 `images { ... }` 子块配置。详细识别规则、预检边界、最终资源验证及诊断字段见[运行时内容保护说明](runtime-content-protection.md)。任务 `checkHardening<Variant>RuntimeStrings` 是独立预检入口。Hardening 主流程仍会自动做最终检查，预检通过不能替代最终 AAB 资源校验。

### `assetProtection`

该新入口配置旧名 `assets` 所代表的受控资产格式转换。

| 配置 | 默认值 | 范围与影响 |
|---|---|---|
| `enabled` | `false` | 开启有明确类型证明的资产转换。 |
| `includes` | `**` | 相对 AAB `assets/` 的路径 glob，不能为空。路径须为相对路径，不能以 `/` 开始、包含 `..` 或使用反斜杠。启用时应缩小到确实归项目所有的文件。 |
| `excludes` | 空集合 | 排除资产路径，优先于 includes。 |
| `images` | `false` | 允许 PNG、WebP、JPEG 图片候选参与像素等价转换。 |
| `fonts` | `false` | 允许 TTF、OTF 字体候选参与 SFNT 表等价转换。 |
| `json` | `false` | 允许 JSON 候选参与 token 等价转换。 |
| `minimumCoverage` | `0.0` | `0.0..1.0`。分母为 include 命中的资产条目，扣除已交由运行时加密处理的路径。选中但格式不支持或对应 `images`、`fonts`、`json` 类型开关关闭的资产仍计入分母，因而会降低覆盖率。 |

每个被改写资产必须能对应到仓库内字节完全一致的自有资源文件。无法证明源文件归属或格式语义时保留原内容。文件路径保持不变。签名证书、密钥库等格式被排除。图片、字体、JSON 的转换类型由对应开关启用，开启 `enabled` 本身不会默认改写所有资产。

## 10. Android 组件、依赖和 Native 库

### `componentProtection`

| 配置 | 默认值 | 范围与影响 |
|---|---|---|
| `enabled` | `false` | 开启 Manifest 组件类的安全重定位。 |
| `includes` | 空集合 | 明确允许的 Manifest 类名集合。启用时至少须有一个 include。每个名称匹配 Java 类名格式 `[A-Za-z_$][A-Za-z0-9_$.]*`。 |
| `excludes` | 空集合 | 从允许集合中排除组件类名，使用相同类名格式。 |
| `minimumCoverage` | `0.0` | `0.0..1.0`。成功产生别名的选中 Manifest 组件数除以选中组件数。无法安全重定位会减少覆盖率。 |

报告会记录组件、Manifest 条目和映射。动态入口及外部契约未证明安全时保留原样或失败，不会仅因 include 命中就保证重定位成功。

### `dependencyProtection`

| 配置 | 默认值 | 范围与影响 |
|---|---|---|
| `enabled` | `false` | 开启依赖中的窄范围 Java utility 类重定位。 |
| `includes` | 空集合 | Maven 坐标 allowlist，格式为三个非空且不含空白的 `group:artifact:version` 段。要处理依赖就必须列出要选择的坐标。启用但保持空集合时不会选择任何依赖。 |
| `excludes` | 空集合 | 从坐标 allowlist 中排除，排除优先。 |
| `minimumCoverage` | `0.0` | `0.0..1.0`。成功处理的选中依赖坐标数除以选中的坐标数。增加后，选中但未证明安全的依赖更可能导致门槛失败。 |

只有无状态、静态调用关系闭合、非 Android 的 Java JAR utility 类可能满足转换证明。服务配置、签名、类名反射、实例状态、外部可见类型等未通过证明的依赖会保留并在 `dependencies.json` 记录原因。坐标、原始依赖工件和运行时字节码行为保持不变。R8 移除或内联后的最终 DEX 贡献需从最终报告观察。

### `nativeProtection`

| 配置 | 默认值 | 范围与影响 |
|---|---|---|
| `enabled` | `false` | 开启 Android ELF Native 库受控格式变换。 |
| `includes` | 空集合 | Bundle 内 `.so` 路径 glob。启用时必须显式列出路径范围，例如 `base/lib/**/*.so`。路径须为相对路径，不能以 `/` 开始、包含 `..` 或使用反斜杠。 |
| `excludes` | 空集合 | 排除匹配的 `.so` 路径，路径须满足相同的相对路径约束。 |
| `minimumCoverage` | `0.0` | `0.0..1.0`。成功添加安全非加载尾部的 selected `.so` 数除以选中的 `.so` 数。 |

转换仅支持受支持 Android ABI 下的 `ET_DYN` ELF，并要求 ABI 路径和 ELF machine 一致。原始 ELF 字节保持完整，仅增加不参与加载的尾部标记。机器码、符号、重定位、SONAME、build-id 和加载指纹不变。格式不受支持的文件会保留并写出原因。

## 11. Bundle 元数据

通过新入口 `bundleMetadata { ... }` 配置。旧 `bundle { ... }` 仍可读取。

| 配置 | 默认值 | 允许值与效果 |
|---|---|---|
| `dependencyMetadata` | `PRESERVE` | 可选 `PRESERVE` 或 `OMIT`。`OMIT` 仅移除精确路径 `BUNDLE-METADATA/com.android.tools.build.libraries/dependencies.pb`，不会改变 Gradle 依赖图、版本、坐标或运行时代码。 |
| `structuralMetadataEntryCount` | `0` | `0..64`。每项写入专用 Hardening AAB 元数据路径，负载为 32 字节，并伴随 ZIP 条目开销。提高数值会增加 AAB 字节和结构条目数。数据不会写入 universal APK。 |

插件会核对新增结构元数据和依赖元数据没有进入 universal APK。该设置参与配置身份，改变后需重新采集匹配的新 baseline。

## 12. 相似度比较

新入口为 `similarityCheck`，兼容入口为 `similarity`。相似度分数是插件自有 AAB/APK 结构分析的 0 到 100 分，越低表示按插件定义的结构越不相似。分数不代表第三方检测器结论。

| 配置 | 默认值 | 范围与效果 |
|---|---:|---|
| `mode` | `OWNED_AAB_APK`，固定 | v1 唯一支持的比较模式，只分析插件定义的自有 AAB/APK 范围。 |
| `baselineDirectory` | `.hardening/baselines` | 不可变 baseline 根目录，按 project key 和 Variant 分区。目录应在受版本控制或受控备份的位置，避免误删。 |
| `minimumImprovementPoints` | `0.01` 分 | `0.01..100.0`。要求每个 gate 维度相对 baseline 至少下降的分数点数。提高会收紧比较门槛。 |
| `enforceRelativeImprovement` | `true`，固定 | v1 强制执行相对 baseline 改善。 |
| `maximumOverallExclusive` | `75.0` | 允许 `0.0..100.0`。相等值在其启用时按 exclusive 语义会被拒绝，但 v1 的绝对总分 gate 不活动。字段仅为兼容与报告输入。 |
| `enforceMaximumOverall` | `false`，固定 | v1 只接受 `false`，因此不会启用绝对总分门槛。 |
| `maximumAabGrowth` | `0.10` | `0.0..1.0`，表示 10% 的 AAB 相对增长比例。v1 会报告该输入，但不执行增长 gate。 |
| `enforceMaximumAabGrowth` | `false`，固定 | v1 只接受 `false`，因此不会启用 AAB 增长硬门槛。 |

第一次运行 compare 前先执行 `captureHardeningBaseline<Variant>`。baseline 与 Variant、ownership、完整配置身份和产物摘要绑定。配置或输入改变后，应审阅并重新捕获对应 baseline。不要把普通 AAB、另一 Variant 或另一个项目的 baseline 混用。

`compareHardening<Variant>` 输出 `similarity-report.json` 和 `.md`。`compareExternalHardening<Variant>` 使用 `-PandroidHardeningReferenceAab=/path/to/reference.aab` 对照外部 AAB，并生成 `external-aab-similarity-report.json` 与 `.md`。生成 JunkCode 不计入现有 owned-code 业务相似度分数。

## 13. 旧插件兼容、迁移、签名和设备

### `existingPlugins`

新入口 `existingPlugins` 对应兼容名 `legacyPlugins`。1.5.9 会执行旧插件兼容审计。至少声明一个实际应用的旧插件，并提供由真实项目状态采集的 baseline。

| 配置 | 默认值 | 范围与作用 |
|---|---|---|
| `mode` | `PRESERVE_UNMANAGED`，固定 | 1.5.9 唯一模式，保持旧插件管理但未被 Hardening 接管的状态。 |
| `verifyCompatibility` | `true`，固定 | 总是验证旧插件兼容性。1.5.9 不支持关闭。 |
| `baselineFile` | 必填 | 旧插件 baseline JSON 路径。不得复制示例占位数据。 |
| `plugin(name)` | 至少一个真实插件 | `pluginId` 用 `[A-Za-z0-9_.-]+` 格式，`expectedVersion` 为非空预期版本。重复 pluginId 不允许。 |
| `configurationInputs` | 每个插件为空文件集合 | 旧插件配置来源文件。已配置文件必须真实存在、位于仓库边界内且不是符号链接。其哈希用于判断配置漂移。 |
| `mappingPaths` | 每个插件为空文件集合 | 旧插件产生的 mapping 路径。要求路径位于仓库边界内且不是符号链接，文件可以尚不存在。 |

首次迁移或审计旧配置时，先运行 `generateHardeningLegacyBaselineCandidate<Variant>`，审阅候选 JSON 和 changes，再将真实确认的结果设为 `baselineFile`。生成候选不是自动接受。README 的任务表列有路径和流程。

### `compatibility`

| 配置 | 默认值 | 范围与作用 |
|---|---|---|
| `autoMigrateLegacyState` | `false` | 默认不迁移旧的可复现性状态。启用时，插件按 descriptor 校验后迁移。 |
| `migrationDescriptor` | 未设置 | 迁移描述文件。只有启用 `autoMigrateLegacyState` 时才需要提供真实、审阅后的 descriptor。文件须在仓库边界内，不得是符号链接，大小必须在 1 字节至 1 MiB 内。descriptor 的 `projectKey` 和 `variant` 必须与当前配置完全一致，缺文件或身份不匹配会失败。 |

descriptor 为严格 JSON 对象，`schemaVersion` 必须是 `2`。根对象必须恰好包含 `schemaVersion`、`projectKey`、`variant`、`state`、`baseline`。`state` 必须恰好包含 `namespace`、`applicationId`、`fromContentDomain`、`toContentDomain`、`fromConfigurationSha256`、`toConfigurationSha256`、`lineageId`、`generation`、`activePayloadSha256`、`mappingSha256`、`registrySha256`、`seedSha256`。所有 SHA-256 必须为 64 个小写十六进制字符。`generation` 是 JSON 数值，读取为 long 后须大于 `0`，`lineageId` 必须为小写 UUID。源 content domain 只能是插件支持的 legacy v1、Hardening 1.2 或 Hardening 1.3 domain，目标必须为 Hardening 1.3 domain。`baseline` 可为 `null`，否则必须恰好包含 `scorerVersion`、`ownershipSha256`、`fromConfigurationSha256`、`toConfigurationSha256`、`legacyPayloadSha256`。迁移前后的 state configuration SHA 和 baseline configuration SHA 各自必须不同。该文件不能用手工占位哈希代替真实状态证明。

该设置不会自动覆盖旧 mapping、registry 或 baseline。迁移目的与输入摘要需逐项审阅。

### `verification`

| 配置 | 默认值 | 范围与作用 |
|---|---|---|
| `debuggableApkVariants` | 空集合 | 指定允许生成可调试派生 APK 的 Variant 名集合。正式 Hardened Release 输出仍按非 debuggable 规则校验。详细派生任务见 `deriveHardening<Variant>DebuggableApk`。 |

### `signing`、`contracts` 与 `benchmark`

| 配置 | 默认值或固定值 | 说明 |
|---|---|---|
| `signing.reuseVariantSigningConfig` | `true`，固定 | 复用目标 Variant 的签名配置。插件验证 Hardened AAB、universal APK 和普通比较 APK 的签名关系。密钥材料由消费项目提供。 |
| `contracts.unresolvedAppReflection` | `FAIL_BUILD`，固定 | 未解析的自有应用反射会使构建失败。 |
| `contracts.unresolvedResourceLookup` | `FAIL_BUILD`，固定 | 未解析的自有资源名查找会使构建失败。 |
| `contracts.externalNames` | `PRESERVE_AND_REPORT`，固定 | 对外部名字契约保持原值并报告。 |
| `benchmark.mode` | `REPORT_ONLY`，固定 | `benchmarkHardening<Variant>` 是报告型生命周期任务，不上传、不执行设备操作。1.5.9 只接受 `REPORT_ONLY`。 |

上述配置块已经标为兼容或废弃。请在业务源码或精确契约规则中处理未解析路径，不要用宽泛规则绕过审计。

### `deviceTest`

新入口为 `deviceTest`，兼容入口为 `deviceAcceptance`。`hardeningRun<Variant>` 是设备安装和启动的入口。它先要求相对相似度比较通过，再安装已验证 APK 并执行稳定观察。

| 配置 | 默认值 | 范围与作用 |
|---|---|---|
| `serial` | 未设置 | 指定 adb 设备序列号，必须是非空且无空白字符的单个 token。设置后只选择该设备。 |
| `autoSelectSingleDevice` | `true`，固定 | v1 自动选择唯一在线设备。关闭自动选择时必须提供 `serial`。 |
| `applicationId` | 未设置 | 可选非空 application ID 覆盖值。 |
| `applicationIdFromVariant` | `true`，固定 | 未设置覆盖值时从目标 Variant 读取 application ID。 |
| `launchActivity` | 未设置 | 可选非空启动 Activity 覆盖值。 |
| `launchActivityFromManifest` | `true`，固定 | 未设置覆盖值时从合并 Manifest 解析 launcher Activity。 |
| `stabilitySeconds` | `30` 秒，固定 | 插件在设备启动后观察 30 秒。此值在 v1 不可调。 |

没有指定 serial 时，在线设备数量必须恰好为一台。未指定 ID 或 Activity 时使用 Variant/Manifest 解析结果。没有连设备或有多台设备都不会猜测选取。设备任务会真实安装、启动 APK，普通构建和 `smokeHardening<Variant>` 的直接调用不会获授权。

## 14. 覆盖率与门槛逐项解释

虽然多个字段名都是 `minimumCoverage`，它们对应的候选集合不同。提高一个字段只收紧该功能自己的门槛。

| 字段 | 统计对象和方向 |
|---|---|
| `code.diversification.minimumCoverage` | 同时检查成功改写 eligible 方法占比及其 eligible 指令占比。两个比例都必须达到门槛。 |
| `resources.values.minimumCoverage` | 成功通过证明、计划重命名的选中 values 资源数 / scoped values 资源数。 |
| `resources.bitmapDiversification.minimumCoverage` | 图片转换的数量覆盖率和总字节覆盖率都必须达标。 |
| `runtimeProtection.minimumStringCoverage` | 仅对旧 `strings` 集合计算成功保护数 / 请求名称数。required 项逐项强制，candidate 未保护只报告，不参与该比例。 |
| `runtimeProtection.minimumAssetCoverage` | `0.0` 关闭 asset 闭包失败门槛，任何大于 `0.0` 的值都会要求全部闭包证明成功。输入范围虽为 `0.0..1.0`，但中间数值不表示百分比。 |
| `runtimeProtection.images.minimumCoverage` | 转换成功的选中图片须同时达到数量覆盖率和字节覆盖率。 |
| `assetProtection.minimumCoverage` | 成功转换数 / include 命中的资产数扣除运行时加密 deferred 路径。选中但不支持或未打开对应格式开关的资产也留在分母。 |
| `componentProtection.minimumCoverage` | 成功重定位的选中 Manifest 组件数 / 选中组件数。 |
| `dependencyProtection.minimumCoverage` | 成功重定位的选中依赖坐标数 / 选中坐标数。 |
| `nativeProtection.minimumCoverage` | 成功添加安全非加载尾部的选中 `.so` 数 / 选中 `.so` 数。 |

安全证明失败的对象不会因为把最低覆盖率调低而变成可转换对象。`minimumCoverage=0.0` 的含义是比例最低门槛为零，并不解除必须显式提供范围、类型验证、ownership 或单项 required 约束。对分母为空的功能，具体结果以该项生成报告中的 `selected`、`scoped`、`eligible`、`transformed` 和 `coverage` 字段为准。

## 15. 任务入口

对 `demoQa` Variant，常用任务如下。完整依赖关系、普通构建边界和各任务说明见 [README 任务表](../README.md#任务表示例-variant-demoqa)。

| 任务 | 用途 |
|---|---|
| `bundleDemoQaHardening` | 对外 AAB 包装入口，启用加固并产出已签名、已验证 AAB。 |
| `assembleDemoQaHardening` | 对外 APK 包装入口，生成并验证签名 universal APK。 |
| `hardeningBundleDemoQa` | 直接 Hardened AAB 入口，调用时传入 `-PandroidHardening=true`。 |
| `hardeningAssembleDemoQa` | 直接 Hardened APK 入口，调用时传入 `-PandroidHardening=true`。 |
| `prepareHardeningDemoQa` | 准备锁定的 mapping、registry、配置身份和调用 salt。 |
| `auditHardeningDemoQa` | 审计所有权源码、契约、规则、运行时读取路径和旧插件。 |
| `verifyHardeningDemoQa` | 验证 AAB、mapping 连续性、Bean 字段和 Retrace。 |
| `archiveHardeningDemoQa` | 仅在验证通过后归档 AAB、mapping 状态和报告。 |
| `captureHardeningBaselineDemoQa` | 捕获不可变普通/Hardening 自有 AAB/APK 比较基线。 |
| `compareHardeningDemoQa` | 按相对改善门槛与 baseline 比较。 |
| `compareExternalHardeningDemoQa` | 与 `androidHardeningReferenceAab` 指向的外部 AAB 比较。 |
| `generateHardeningLegacyBaselineCandidateDemoQa` | 生成可审阅的旧插件 baseline 候选及变化清单。 |
| `checkHardeningDemoQaRuntimeStrings` | 独立预检运行时字符串和读取器。不会生成 Hardened AAB。 |
| `benchmarkHardeningDemoQa` | `REPORT_ONLY` 生命周期报告任务。 |
| `smokeHardeningDemoQa` | 设备验收内部任务，只由授权的 Run 入口调用。 |
| `hardeningRunDemoQa` | 相似度比较通过后，在授权设备安装并启动 APK。 |

JunkCode 任务包括 `generateHardeningDemoQaJunkCode`、`mergeHardeningDemoQaJunkManifest` 和 `injectHardeningDemoQaJunkCalls`。多数低层 `protectHardening...`、`relocateHardening...`、R8、签名及验证任务由入口任务编排，通常不应手工拼接依赖顺序。不要将上传、发布或通知任务和上述 Hardening 任务放在同一调用中。

## 16. 产物、状态和报告位置

以下路径以应用模块的 Gradle `buildDirectory` 和项目配置为基准。

| 类型 | 默认位置 |
|---|---|
| Hardened AAB | `build/outputs/hardening/<variant>/<variant>-hardened.aab` |
| Hardened universal APK | `build/outputs/hardening/<variant>/<variant>-hardened-universal.apk` |
| Ordinary universal APK | `build/outputs/hardening/<variant>/<variant>-ordinary-universal.apk` |
| JunkCode 中间输出 | `build/intermediates/hardening/<variant>/junk-code/` |
| 通用审计 | `build/reports/hardening/<variant>/audit.json` |
| Bundle 验证 | `build/reports/hardening/<variant>/bundle-verification.json` |
| Mapping 验证 | `build/reports/hardening/<variant>/mapping-verification.json` |
| APK 验证 | `build/reports/hardening/<variant>/universal-apk-verification.json` |
| 相似度 | `build/reports/hardening/<variant>/similarity-report.json`、`similarity-report.md` |
| 外部 AAB 比较 | `build/reports/hardening/<variant>/external-aab-similarity-report.json`、`.md` |
| DEX/资源分类 | `category-report.json`、`controlled-transformations.json` |
| 组件 | `components.json`、`component-classes.json`、`component-mapping.json` |
| 依赖 | `dependencies.json` |
| 运行时字符串 | `runtime-strings-preflight.json`、`runtime-readers.json`、`runtime-strings-final.json` |
| JunkCode | `junk-code-generation.json`、`junk-code-calls.json`、`junk-code-aab-verification.json`、`junk-code-apk-verification.json` |
| 旧插件 baseline 候选 | `build/reports/hardening/<variant>/legacy-baseline/candidate.json` 和 `changes.txt` |
| Mapping 状态 | `<storeDirectory>/<projectKey>/<variant>/current/`、`history/`、`quarantine/`、`locks/` |
| Similarity baseline | `<baselineDirectory>/<projectKey>/<variant>/v1/` |

每个最终验证报告绑定当前 AAB/APK 哈希。旧构建的报告不能证明新产物通过。JunkCode 中间输出会随重新生成被替换，也会由 Gradle clean 清除。报告中的 `generatedBytes` 是生成器文件总大小，不等于最终 APK 净增量。

## 17. 配置变更影响与排障

- 改变 JunkCode 计数、保护范围、Variant、规则、mapping、seed 或 Bundle 元数据会改变完整配置身份，可能要求重新采集 mapping 连续性或 similarity baseline。已归档历史状态不会自动覆盖。
- `minimumCoverage`、SimHash 距离、pHash 距离、SSIM 和相似度改善点数是构建门槛。提高门槛通常减少可接受候选并增加构建失败概率。降低门槛不会令无法证明语义安全的对象强制变换。
- 构建提示 ownership 为空时，先确认目标 Application 模块、生产 source set 和 `targetVariants` 名称。自定义资源目录由 AGP API 解析，图片 glob 按模块相对路径匹配。
- 旧插件兼容失败时，检查实际应用插件 ID/版本、配置输入文件摘要、mapping 路径和最新 baseline candidate。baseline 与真实消费项目状态必须一致。
- Mapping 或 baseline 身份不匹配时保留报告和现有状态，确认 project key、Variant、配置与消费输入，再按流程采集新状态。
- 签名失败时配置目标 Variant 的真实签名。仓库示例不含 keystore 或密码。
- 设备任务失败时确认设备在线、serial 唯一、application ID 和 launcher Activity 正确。只有 `hardeningRun<Variant>` 会授权安装与启动。
- 查看 Native、资产、资源和字符串的 `reason` 字段，区分 scope 不匹配、源文件归属不明、格式不支持、读取器未闭合及语义等价未证明。插件会保留未证明的内容，并按配置门槛决定任务是否失败。

## 18. 兼容 DSL 名称

| 兼容入口 | 推荐入口 |
|---|---|
| `variants { include(...) }` | `targetVariants(...)` |
| `rules { ... }` | `proguardRules { ... }` 或 `proguardRules("file.pro")` |
| `legacyPlugins { ... }` | `existingPlugins { ... }` |
| `bundle { ... }` | `bundleMetadata { ... }` |
| `similarity { ... }` | `similarityCheck { ... }` |
| `deviceAcceptance { ... }` | `deviceTest { ... }` |
| `dependencies { ... }` | `dependencyProtection { ... }` |
| `nativeLibraries { ... }` | `nativeProtection { ... }` |
| `assets { ... }` | `assetProtection { ... }` |
| `components { ... }` | `componentProtection { ... }` |
| `enabled.set(...)` | `-PandroidHardening=true` 或 Hardening 包装任务 |
| `reproducibility.fixedSeed.set(...)` | `-PandroidHardeningFixedSeed=...` |

兼容入口保持可读和可迁移。发生同义入口冲突时不要同时配置两个别名，保持单一配置来源。
