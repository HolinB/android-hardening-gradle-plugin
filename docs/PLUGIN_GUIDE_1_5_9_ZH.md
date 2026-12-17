# Hardening 1.5.9 升级说明

完整 DSL、默认值、范围、数值影响、任务和报告说明见[1.5.9 中文使用手册](PLUGIN_MANUAL_1_5_9_ZH.md)。

1.5.9 将 v3 垃圾代码生成的默认规模提升到每个选定 Variant 200 个 payload 类和 2,000 个计算方法，并包含增强的自有 DEX 结构随机化。插件坐标和 `hardeningw` 启动器版本同步为 1.5.9。

## 默认生成规模

`classCount` 统计普通类，`activityCount` 在其上额外计数。新默认值为 192 个普通类、8 个禁用且不导出的 Activity、每类 10 个计算方法。因此每个 Variant 有 200 个 payload 类和 2,000 个计算方法。构造方法、Activity 生命周期方法、运行入口及可能的分组辅助类单独计数。普通构建不接入这些生成产物。

v3 采用多种整数方法签名、算术表达式和代码块模板组合方法体。类名和方法身份由 lineage seed 与 Variant 派生，方法体内容使用本次构建的 invocation salt。方法间可形成有界调用链，也可跨类相互引用。最终 AAB/APK 核验会检查生成类、资源、Manifest 组件和 Application 到每个计算方法的可达调用链。

`androidHardening.junkCode` 由消费项目显式设置的计数继续生效。只有采用插件默认值的项目会从 100 个普通类、8 个 Activity 和 1,080 个计算方法切换到新规模。较大的默认调用量会增加应用启动计算工作量，应结合消费应用的启动预算评估。

## 升级操作

将插件声明更新为 1.5.9，并使用同版本 portable Maven 仓库。启动器 `hardeningw --version` 也应显示 1.5.9。

```kotlin
plugins {
    id("com.holin.android.hardening") version "1.5.9" apply false
}
```

默认 JunkCodePolicy 的变化会改变生成配置身份。应用维护者应审阅新的实际配置，并在需要时重新采集对应 Variant 的 mapping 或相似度基线。历史报告仍绑定原始构建输入和产物，不能代表 1.5.9 构建。

## 文档与验证

垃圾代码 DSL、模板、随机性来源、运行接入、资源和最终产物核验细节见[垃圾代码生成说明](junk-code-generation.md)。本仓库的 1.5.9 源码测试和 portable 包校验范围见[本地验证记录](RELEASE_1_5_9_VERIFICATION.md)。
