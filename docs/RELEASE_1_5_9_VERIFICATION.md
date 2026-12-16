# Hardening 1.5.9 本地验证记录

验证日期为 2026-12-16，验证对象为当前仓库的 1.5.9 源码与 portable Maven 包。

## 版本和默认生成规模

- 插件版本和 `hardeningw` 启动器版本均为 `1.5.9`。
- 默认配置为每个选定 Variant 生成 192 个普通类、8 个 Activity，总计 200 个 payload 类。
- 每类有 10 个计算方法，总计 2,000 个计算方法。构造方法、Activity 生命周期方法、运行入口和辅助调用组另计。
- 默认资源数量为 8 个 layout、40 个 drawable 和 40 个 string。

## JVM 验证

执行命令如下。

```shell
./gradlew --offline --no-daemon --max-workers=4 --rerun-tasks test verifyPortableHardeningPlugin
```

Gradle 返回 `BUILD SUCCESSFUL`。JUnit XML 汇总为 861 项测试、0 失败、0 错误、1 项跳过。跳过项为 `HardeningLauncherContractTest` 中依赖 `pwsh` 的 PowerShell 入口测试，本机未安装 PowerShell。

本轮使用临时默认规模探针验证了 generator v3、200 个 payload 类、2,000 个计算方法、8 个 layout、40 个 drawable、40 个 string、多种方法 descriptor 和跨类调用边。记录结果后按仓库要求删除了临时测试代码，最终生产验证在清理后运行。

## Portable 包

`verifyPortableHardeningPlugin` 成功。产物位于 `build/distributions/hardening-gradle-plugin-1.5.9-portable-maven.zip`，大小为 27,457,871 字节。

```text
SHA-256  b67f69b3e29aa753061f9154d3e1f9e7450f658acb259b749321dce1e44f0180
```

使用 `./hardeningw --version` 验证启动器，输出为 `1.5.9`。启动器中的 Release 地址及摘要已与上述包名和 SHA-256 一致。

## 验证范围

本记录覆盖插件 JVM 测试、临时生成规模探针和 portable 包校验。未在消费项目构建 AAB/APK，未执行设备或业务流程验收，也未进行两个真实消费包之间的代码相似度 A/B 测量。生成垃圾代码独立于业务 ownership 和业务相似度评分。自有 DEX 结构改写使用相似度评分、语义检查和覆盖率门禁选择候选结果，实际消费包的相似度变化仍需基于对应构建产物测量。
