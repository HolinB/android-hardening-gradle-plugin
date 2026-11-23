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
