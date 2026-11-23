# Android Hardening Gradle Plugin 1.5.7

1.5.7 修复 WebP 编解码器注册依赖 ImageIO 初始化顺序的问题。Gradle 进程提前初始化 ImageIO、线程上下文类加载器看不到插件依赖时，旧实现可能将正常 WebP 误判为不支持的格式，最终触发图片覆盖率不足。

## 修复范围

- 公共编解码层通过插件类加载器加载固定的 WebP reader/writer SPI，定向注册到当前 IIORegistry；保留 `webp-imageio:0.10.2` 的 runtimeOnly 依赖方式。
- 按实际 Class 身份选择当前插件的 provider，避免选中另一个项目同名但来自不同类加载器的实例；每次查询当前 registry，可恢复被移除的 provider，无需全局初始化标志或逐图片扫描类路径。
- 注册过程对当前 registry 加锁，reader/writer 每次独立创建；不修改调用线程的上下文类加载器。
- 像素一致性、感知变化、尺寸调整、图片语料和产物语义校验共用 WebP provider；真正的无效图片继续按原规则处理。
- 缺失运行依赖、SPI 创建失败和 native 链接错误保留原因，明确报告编解码环境问题，不再被图片或 assets 的通用兜底吞掉。

原有覆盖率要求、PIXEL_EXACT 检查与业务配置不变。1.5.6 的运行时分析修复及已有能力继续保留。

## 构建与接入

在插件仓库执行：

```sh
./gradlew --offline --no-daemon --console=plain compileKotlin jar validatePlugins verifyPortableHardeningPlugin
```

交付文件：

- `build/distributions/hardening-gradle-plugin-1.5.7-portable-maven.zip`
- `build/distributions/hardening-gradle-plugin-1.5.7-portable-maven.zip.sha256`
- `build/portable/staging/1.5.7/repository`

校验 ZIP 外层 SHA-256 及包内 SHA256SUMS 后，消费方更新插件版本、portable 仓库路径和原始实现 JAR 的 SHA-256：

```kotlin
plugins {
    id("com.holin.android.hardening") version "1.5.7" apply false
}
```

原始实现 JAR 位于：

```text
repository/com/holin/android/hardening/hardening-gradle-plugin/1.5.7/hardening-gradle-plugin-1.5.7.jar
```

升级后可移除消费方 `RewriteHardeningBundleTask.doFirst` 中的 ImageIO 注册补丁。保留原有 mapping、registry、lineage 及旧版 portable 仓库。Gradle、AGP、Kotlin 和应用依赖仍由消费环境提供，不覆盖已交付的 1.5.6 文件。

## 验证范围

本轮临时缺陷用例在修复前 4 项全部按预期失败。修复后 170 项相关 JVM 测试通过，其中新增 7 项覆盖提前初始化/缺少 provider、读写恢复、重复移除与重注册、并发、不同插件类加载器、运行依赖缺失和损坏图片。新增测试源码和编译产物已按任务要求清理，原有测试保持不变。

生产构建、portable 产物身份和 Toucha 消费验证记录见 [1.5.7 交付验证](RELEASE_1_5_7_VERIFICATION.md)。本地构建与静态产物验证不等同于设备、业务验收或远程发布；既有历史版本固定测试和未运行的完整 functional/CI 矩阵另行记录。
