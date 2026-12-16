# Generated junk code / 垃圾代码生成

Selected hardening builds generate an isolated class JAR, disabled Activities, layouts,
drawables and strings by default. Ordinary Android builds and runtime-string preflight
do not register this payload. No additional plugin or Java source compiler is required.

选定的加固构建默认生成隔离的 class JAR、禁用的 Activity、布局、drawable 和 string。
普通 Android 构建及独立字符串预检不接入这些产物。生成器复用插件已有 ASM，
无需 AndroidJunkCode、JavaPoet、额外 Java 源码编译或 JSON profile 状态。

```kotlin
androidHardening {
    junkCode {
        enabled.set(true)
        packageCount.set(4)
        classCount.set(192)
        activityCount.set(8)
        methodCountPerClass.set(10)
        drawableCount.set(40)
        stringCount.set(40)
    }
}
```

`classCount` counts ordinary classes; `activityCount` is additional. Counts are totals
per variant, not per package. Each Activity adds one layout. Each class, including an
Activity, gets `methodCountPerClass` generated methods in addition to its constructor
and applicable lifecycle method. The defaults therefore add 200 payload classes
(192 ordinary classes and eight Activities), 2,000 generated computation methods,
eight layouts, 40 drawables and 40 strings. Runtime dispatcher/helper classes are
additional. Infrastructure methods and resource keep metadata are counted separately.

`classCount` 是普通类总数，Activity 另计；数量按变体计算，不是每个包的数量。
每个 Activity 对应一个布局；每类生成的方法数不包含构造和生命周期方法。
默认 payload 共 200 个类（192 个普通类和 8 个 Activity）、2,000 个计算方法、
8 个布局及各 40 个 drawable/string。运行入口和辅助类额外计数，基础设施方法与
资源保留声明另计。
数量可以为零；生成类时 `packageCount` 必须大于零。
负数、计数溢出以及超过 JVM 单类方法或 Android 单类型资源数量限制的配置会直接失败。
插件不会自动调整消费项目的 multidex 配置。

要对应旧配置的 30 个包、每包 8 个普通类和 5 个 Activity，可将上述数量改为
`packageCount.set(30)`、`classCount.set(240)`、`activityCount.set(150)`、
`methodCountPerClass.set(18)`、`drawableCount.set(215)`、`stringCount.set(378)`。
这组配置会在应用启动时执行 7,020 个计算方法。默认配置执行 2,000 个。

To disable generation for hardening builds:

关闭加固构建中的垃圾代码生成：

```kotlin
androidHardening {
    junkCode { enabled.set(false) }
}
```

## Isolation and reproducibility / 隔离与复现

- Names and method signatures derive from the existing lineage seed and variant identity. Call chains, method bodies,
  drawable colors and string values derive from invocation salt. The existing
  `-PandroidHardeningFixedSeed=...` option also controls this feature. No raw seed is
  written to these reports. JAR entry order and timestamps are deterministic.
- Class names are in a dedicated generated package. Resource names have a dedicated
  generated prefix. Exact keep rules retain only these classes and resources.
  Generated content is excluded from source-proven business ownership, naming registry,
  protection coverage and the existing owned-code similarity score.
- All configured computation methods are called through a generated dispatcher when
  the Application constructor finishes. A synchronized guard executes one round per
  application classloader (normally once per app process), and a private volatile field
  retains the result. No I/O, logging, thread creation, business callbacks or intentional
  exceptions are generated. There are no static initializer side effects.
- A custom Application keeps its existing class and constructor behavior; the plugin
  adds a stack-neutral call before successful constructor returns and verifies that
  removing these calls exactly restores the normalized original bytecode. With the
  framework default Application, the manifest selects a generated Application subclass.
  No bootstrap is added when there are no configured computation methods.
- Calls execute on the startup thread and their cost grows with the configured counts.
  Lint reports issues; R8 performs shrinking. Exact keep rules remain necessary alongside
  actual calls to preserve the methods and prevent optimization of pure computations.
- Activities are system `android.app.Activity` subclasses, with `enabled=false` and
  `exported=false`, no intent filters and no new permissions. They are never launched
  automatically. Layouts use system widgets only.
- Generation configuration is included in the complete configuration fingerprint.
  Enabling the feature or changing its counts can require a new similarity baseline.
  Existing mapping, registry and baseline state is never automatically overwritten.
  Disabling the feature omits its fields from configuration identity.

生成器 v3 使用 lineage seed 和变体身份派生类名、方法名和签名。每次构建的 salt
决定方法体、调用关系、颜色和字符串值。固定种子可复现同一份生成内容。
每个方法从 8 种整数签名中选取一种，用 16 种算术表达式和 7 种代码块形式组合
2 至 4 段计算，覆盖直线运算、条件分支、有限循环和多路选择。
类之间可以双向引用，例如 `A.f → B.g` 与 `B.h → A.i`。每个生成方法只出现在
一条调用链中，单链最多 5 个计算方法。单类配置由入口直接调度。

生成内容独立于业务源码 ownership、命名 registry、覆盖率和业务相似度评分。
保留规则只匹配生成的内容。Application 构造完成时通过生成入口调用全部配置的计算方法，
同步开关保证每个应用类加载器只执行一轮
（通常对应每个应用进程），计算结果写入私有 volatile 字段。

自定义 Application 保留原类及构造逻辑，只在构造正常返回前插入调用，并进行逆向字节码
校验；使用系统默认 Application 时，Manifest 改为生成的 Application 子类。
没有计算方法时不添加运行入口。调用在启动线程执行，数量增大会增加启动开销。
Lint 负责检查，R8 负责裁剪；实际调用与精确 keep 规则同时生效，防止纯计算被内联或删除。
仅执行 Activity 类中的静态计算方法，不实例化 Activity 或调用其生命周期。

生成的 Activity 使用系统基类，显式禁用且不导出，不包含 intent-filter 或新增权限，
不会自动启动。启用时，生成器版本参与配置指纹。从 v2 升级到 v3 后，使用
`captureHardeningBaseline<Variant>` 在审阅后的同一配置上重新采集比较基线。
旧版 v2 清单仍可读取，其计算方法签名为 `(I)I`。

## Owned DEX comparison / 业务代码相似度

自有业务代码由 `code.diversification` 独立处理。默认 DEX 模式下，关闭强制增长上限时，
插件为符合条件且包含 12 至 4,096 条指令的方法比较不同的指令间距和条件分支布局。
候选布局须通过原有的指令片段和 SimHash 检查，再按原方法结构相似度择低选用。
遇到跳转编码变化时优先尝试保留原分支的紧凑布局。开启强制增长上限后使用原有预算分配。
构造方法、协程状态机、同步方法及外部契约等继续按既有规则排除。
评估业务代码时应在同一版本、同一归属范围下比较两次构建的 `CODE_METHODS` 和
`LONG_METHODS`。整包中的生成方法数量和指纹种类只能说明生成部分的变化。

## Outputs and verification / 产物和核验

Stable task outputs are under `build/intermediates/hardening/<variant>/junk-code/`.
They include `classes.jar`, `res/`, `AndroidManifest.xml`, `keep.pro` and `inventory.json`.
They are replaced on regeneration, excluded from ordinary builds even if files remain,
and removed by Gradle clean. Temporary staging uses the existing invocation scratch area.
AGP may assign its own JAR and resource output locations; the task publishes the same
payload to those public-API locations, including on AGP 8.8 and 8.10.

The following reports are under `build/reports/hardening/<variant>/`:

| Report | Meaning / 含义 |
| --- | --- |
| `junk-code-generation.json` | Policy, generator version, expected identities, generated-file hashes and byte count / 配置、版本、预期身份、文件哈希与生成字节数 |
| `junk-code-calls.json` | Application entry, injected call count, bytecode hashes and inverse proof / Application 入口、插入调用数、字节码哈希及逆向校验 |
| `junk-code-aab-verification.json` | Actual class, method, resource and component checks before AAB archival / AAB 归档前的实际内容核验 |
| `junk-code-apk-verification.json` | Actual payload checks on the signed APK candidate before publication / 签名 APK 发布前的实际内容核验 |

Verification reports identify the exact artifact hash and invocation salt hash. A report
from another build is not evidence for the current artifact. APK verification converts
a temporary copy to protobuf resources with the consumer's AAPT2 and deletes that copy;
the delivered signed APK is not changed by verification. The final DEX check also follows
the Application constructor, dispatcher and helper call groups to every configured
computation method. `runtimeCalls.reachableGeneratedMethods` records the verified count.

生成报告中的 `generatedBytes` 是生成器输出文件的总大小，不是最终 APK 的净增量。
最终报告绑定实际 AAB/APK 哈希；旧报告不能用于认定新产物通过。APK 校验使用消费方
AAPT2 转换临时副本并在校验后删除，不修改交付的签名 APK。
最终 DEX 核验同时检查 Application 构造方法 → 运行入口 → 分组调用 → 全部计算方法，
缺失调用会阻止产物通过。`runtimeCalls.reachableGeneratedMethods` 记录已核验的可达方法数。
v3 清单的 `classes[].descriptors` 与方法名一一对应，`runtime.links` 记录跨类调用。
最终 DEX 按调用者、目标和签名逐条核对。报告中的 `runtimeCalls.crossClassCalls`
统计计算方法之间的调用边，`runtimeCalls.signatureCount` 统计实际使用的签名种类。
入口接入任务为 `injectHardening<Variant>JunkCalls`，位于已有运行时保护和组件处理之前。

Package size, installation work and build time increase with the configured counts.
Measure those costs against the same consumer configuration with generation disabled.
Artifact checks and device smoke tests do not replace acceptance of the consumer's
business workflows.

配置数量会影响包体、安装工作量和构建时间，应与同一消费配置关闭本功能时进行对照。
产物校验及设备冒烟不能替代消费项目的完整业务验收。
