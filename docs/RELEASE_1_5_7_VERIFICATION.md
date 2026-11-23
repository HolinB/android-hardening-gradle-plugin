# Hardening 1.5.7 本地交付验证

日期：2026-11-18。基于当前 1.5.6 工作区修复 WebP codec 注册顺序问题，版本升级为 1.5.7。

## 产物身份

| 项目 | 值 |
| --- | --- |
| portable ZIP | `build/distributions/hardening-gradle-plugin-1.5.7-portable-maven.zip` |
| ZIP SHA-256 | `bcec33334903335ef77de2953c0c07c8b71df544ce639f86d88666c211dddc01` |
| ZIP 字节数 | 27416462 |
| 实现 JAR SHA-256 | `e2d2e319308bf679094ca6c1bde001e1a1ee1f6e0981db4fdc5ec6e684cfdb77` |
| 包内 SHA256SUMS | 75 个文件全部通过 |
| 实现 Manifest / POM / marker POM | 均为 1.5.7 |

ZIP CRC、外层 checksum、sources JAR 与生产源文件一致性检查通过。启动器版本和固定 ZIP 哈希已同步。

## 清理前回归证据

- 原有缺陷复现：4 项临时用例均按预期失败。
- 修复后：170 项相关 JVM 测试通过，0 失败、0 跳过；包含 7 项本轮临时回归用例。
- Toucha 真实 Gradle daemon：同一进程连续两次验证，每次 291 张 WebP；移除 reader/writer 并设置不可见插件的线程上下文类加载器后，插件自行恢复并完成像素校验，读写 provider 均可用。
- 所有本轮临时测试源文件、对应编译类和 Gradle init 脚本均已删除；128 个既有测试相关文件逐文件哈希保持不变。

## 清理后生产验证

```sh
./gradlew --offline --no-daemon --console=plain compileKotlin jar validatePlugins verifyPortableHardeningPlugin
```

通过。第一次生产包验证耗时 19 秒；启动器哈希同步后的最终检查耗时 14 秒。产物字节与已校验 SHA-256 一致。

Toucha 已更新插件版本、portable 仓库路径和实现 JAR 固定哈希，并移除项目中 ImageIO 注册的 16 行补丁。最终冷启动加固 AAB 构建成功，耗时 14 分 47 秒，命令为：

```sh
./gradlew :app:bundleTouchaReleaseHardening --no-daemon --stacktrace --console=plain
```

- AAB：`app/build/outputs/hardening/touchaRelease/touchaRelease-hardened.aab`
- 字节数：49050643（46.78 MiB）
- SHA-256：`b51a39f8889b565e20de2c1c3f11b20b1fedcf7dc5d40cbae3e466df443d4b97`
- 包名：`com.toucha.funny`；应用版本：`1.0.0` / `5`；minSdk 26 / targetSdk 36；debuggable=false。
- 交付报告确认解析及实际加载的 1.5.7 JAR 均匹配上面的固定哈希。
- 图片覆盖率：89/89，包含 77 WebP 与 12 PNG，数量和字节覆盖率均为 100%；PIXEL_EXACT 保持。
- Hardening 重写、签名、bundletool、mapping、归档和交付校验通过。独立 jarsigner 与 ZIP CRC 通过，交付报告 10 个文件引用哈希全部匹配。jarsigner 保留自签名证书及未带时间戳的常规提示。
- 最终 AAB 认证：307 个字符串、614 个 locale 配置、69 个 assets、192 张运行时保护图片。
- ABI：arm64-v8a、armeabi-v7a。

AAB 生成前已清理本轮临时测试与 init 脚本；本次产物来自已移除项目补丁的 1.5.7 生产链路。

## 范围与本地证据

本地证据目录：`.superpowers/hardening-1.5.7-20261118/`；Toucha 同名目录保存 daemon 复现及最终构建日志。原有用户改动保持；未提交或推送 Git，未发布外部 Maven / Plugin Portal / GitHub Release。

此次运行了受影响的图片、资源规划及语义验证测试，没有运行完整 JVM/functional TestKit/远程 CI 矩阵。既有历史版本固定测试保留原文件；设备、API26 和业务验收未执行。
