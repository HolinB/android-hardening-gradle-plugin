# Hardening 1.5.8 本地交付验证

2026-11-23 验证了本地 `main` 的发布提交 `a39b5f5` 和 NearHi `nearhiRelease` 的消费结果。公开仓库中对应的提交是 `11cb60a`，其中的历史产物路径已改为项目相对路径。

## 插件产物

| 文件 | SHA-256 |
| --- | --- |
| `hardening-gradle-plugin-1.5.8.jar` | `3dfa735e3971a26eba8ae6df14dc77c2dd456d0ec0d438a559de9ded420c916b` |
| `hardening-gradle-plugin-1.5.8-portable-maven.zip` | `31e1f9ea2786fc8f5f1ad97562b7e20d667edb788b092ae01d9ca2ebbfaf3ace` |

`verifyPortableHardeningPlugin`、ZIP CRC 和包内 75 项 `SHA256SUMS` 全部通过。`hardeningw --version` 返回 `1.5.8`，启动器固定的 ZIP 摘要与实物相符。通过 `git archive a39b5f5` 导出已提交源码，在新目录使用 `--offline --no-build-cache` 重跑 Kotlin 编译、插件验证和 portable 打包，JAR 和 ZIP 都与上表逐字节校验一致。

## 清理前的回归证据

- 诊断回归首先在旧实现上失败。增强诊断后，审计、WebP、图片缩放、资源规划和语义验证共 114 项测试通过，失败和跳过均为 0。其中两项是本轮临时用例。
- 在 NearHi 指向暂存区旧 Toucha 基线的临时副本，实际审计同时报告了 `stringFog.configuration` 的源文件和两端摘要，以及 Toucha 与 NearHi 两套任务名。
- 候选命令单独执行了一个 Gradle 任务。它从旧副本生成 4 项变化，分别为源文件 SHA-256、Git blob、冻结配置块 SHA-256 和任务名。生成的 JSON 与已审阅的 NearHi 基线语义一致。对正式基线再生成时差异为 0，候选和输入字节完全一致。插件 JAR 摘要变动或区域标记缺失的负例均按预期失败。

## 生产构建与 NearHi 产物

删除临时测试后，在插件仓库执行 `compileKotlin jar validatePlugins verifyPortableHardeningPlugin`，产物摘要保持一致。清理应用迁移测试的临时基线和 Gradle init 脚本后，执行 `./gradlew --offline :app:bundleNearhiReleaseHardening`，耗时 13 分 21 秒。

| NearHi 检查项 | 结果 |
| --- | --- |
| Legacy 审计与交付报告 | 均为 `PASS`，实测 `generateStringFogNearhiDebug` 和 `generateStringFogNearhiRelease` |
| 插件身份 | 配置的固定摘要、解析 JAR 和实际加载 JAR 均与上表一致 |
| 加固 AAB | `nearhiRelease-hardened.aab`，50,030,794 字节 |
| AAB SHA-256 | `6190089c7417270d9a8d0305e696b90764c4b3c82b53c2668e8821646d2e99d7` |
| 签名与完整性 | `jarsigner -verify`、bundletool 和 ZIP CRC 全部通过，交付报告中 10 项文件引用的摘要通过复算 |
| 目标位图 | 89/89，含 77 张 WebP、12 张 PNG，`PIXEL_EXACT`，数量和字节覆盖率均为 100% |

验证范围为上述定向 JVM 测试及真实应用构建。全量 TestKit、远程 CI、API 26 真机及业务验收待执行。本次交付渠道为本地 portable Maven 仓库。

## 2026-12-04 源码复核与分发构建

从独立源码目录使用 JDK 17、Gradle 8.13 离线重建时，首次生成的实现 JAR 与上表相同，portable ZIP 的摘要却发生变化。差异来自 `THIRD_PARTY_LICENSES.txt` 及其校验行。旧打包逻辑在 Gradle 缓存缺少上游 POM 时按 group 推断许可证，其中把 `smali-dexlib2:3.0.9` 的 BSD 3-Clause 写成了 Apache 2.0。

打包现在使用 `gradle/portable-runtime-licenses.txt` 中的 23 个精确依赖坐标及已核对的许可证名称。漏掉一个坐标的清单在强制执行打包准备任务时失败。分别使用仓库缓存和用户缓存重建，JAR 和 ZIP 均与上表逐字节一致。强制重跑打包也得到相同的 27,436,462 字节 ZIP。启动器固定摘要、外层校验文件、ZIP CRC 和内部 75 项摘要相符。

| 验证条件 | 结果 |
| --- | --- |
| 使用仓库原有的 JVM 测试源码 | 852 项通过，8 项失败，1 项跳过。启动器、示例、CI、打包契约的断言仍固定到 1.4.2 或 1.5.4。 |
| 临时将这些既有测试及消费示例中的版本字面量对齐到 1.5.8，再运行 JVM 测试 | 860 项通过，0 项失败。因本机缺少 PowerShell，1 项跳过。 |
| 临时对齐消费版本后运行完整 TestKit | 77 项中 68 项通过，9 项失败。6 项仍查找构建结束后已清理的映射工作文件，1 项查找临时的自有产物清单，1 项要求两次构建的交付与清理报告完全相同。固定种子用例在该报告断言之前已确认 AAB、APK 和 R8 mapping 相同。另 1 项因嵌套 Gradle 连接失败，单独重跑其测试类时 9 项全部通过。 |

当前源码的构建和分发验证覆盖 `checkHardeningEnvironment`、`compileKotlin`、`jar`、`validatePlugins` 和 `verifyPortableHardeningPlugin`。应用消费和设备验证的日期与范围见上文。
