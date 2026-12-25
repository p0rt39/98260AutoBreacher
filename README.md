# 98260 AutoBreacher

针对 Xiaomi/Redmi 设备应用 **CVE-2026-98260** 获取临时Root的 Android 应用：按当前设备的机型 / 内核版本自动选择匹配的偏移配置与payload，通过 Shizuku 或本机 ADB 通道启动临时 root（KernelSU late-load），并提供开机自动恢复Root 的能力。

⚠️ **提权漏洞利用为风险行为，本项目仅供学习使用，本工具及开发者不对可能造成的任何损害负有任何责任。**

⚠️ **仅在你自己拥有的设备上使用。**
 
> 本工具会写入内核内存，错误的内核偏移可能导致内核 panic、无限重启（bootloop）或设备无法进入系统。请先阅读[注意事项](#注意事项)。

---

## 功能

- **设备自动识别与偏移配置匹配**：从 `assets/profiles/*.json` 加载各设备配置，按内核 release、
  设备代号、构建号、指纹、Android 版本等条件打分，选出最具体且唯一匹配的配置；未匹配、冲突或
  payload 缺失时拒绝执行。
- **多种执行通道**：
  - **Shizuku**（优先）：无需额外配置，授权本应用即可执行 shell 命令；
  - **本机 ADB 通道**：通过一次临时 root 安装 ADB 公钥与 `persist.adb.tcp.port`（TCP 5555）通道，
    重启后无需 Shizuku 也能获取 Root。
- **一键获取临时 Root**：执行预检（环境、SU 管理器、单次开机尝试锁）→ 等待开机稳定 → 复制并启动
  所选 payload → 读取实时日志 → 校验 uid / SELinux 状态。
- **开机自动恢复 Root**：可选开关，开机解锁后自动通过 ADB 通道恢复临时 Root；开启前有 bootloop
  风险确认。可同时选择获取 Root 后自动以 root 启动 Shizuku。
- **失败保护（parked）**：同一开机周期只允许一次 exploit 尝试；一旦启动 payload 即写入尝试锁，
  失败后禁止重试，需重启设备清除。
- **Material Design 3 界面**：主页状态卡片、偏移配置页（当前匹配 / 偏移常量 / 已加载配置）、
  结构化运行日志页、状态与日志复制。

---

## 工作原理

1. **环境预检**（`EnvironmentChecker`）
   - 系统尚未获取 Root / 未加载 KernelSU；
   - 本次开机未执行过 exploit 且无驻留 timer 进程（parked 状态来自 App 记录、自动恢复记录、锁文件
     `fake.<boot_id>.lock`、标志文件或驻留进程）;
   - 存在可用的 shell 通道（Shizuku 已授权，或本机 ADB 通道可达且密钥已授权）；
   - 已安装任一支持 `ksud late-load` 的 KernelSU 系 SU 管理器（KernelSU、KernelSU Next、SukiSU
     Ultra、MKSU、BakaSU / ReSukiSU，或任意自带 `libksud.so` 的包）。优先使用当前配置的
     `ksu_package`，否则自动选择已安装的可用管理器并通过 `AUTOBREACHER_KSU_PACKAGE` /
     `AUTOBREACHER_KSU_KMI` 传给 payload；未检测到可用管理器时阻止执行（手动路径可确认后继续），
     不消耗本次开机尝试机会。
2. **等待开机稳定**（`ExploitRunner`）
   - 至少等到开机 120 秒且 1 分钟 loadavg 不高于 `max(4, CPU 核数)`（最多额外等 60 秒），避免开机
     后台分配的 order-0 页把受害者 order-1 slab 页提前拆分。
3. **偏移配置选择**（`DeviceProfiles`）
   - 匹配 `match` 条件并求和打分，`kernels`(1000) > `kernel_regex`(600) > `fingerprints`(500) >
     `builds`(400) > `fingerprint_regex`(300) > `build_regex`(250) > `devices`/`models`(100) >
     `android_releases`(100)。最高分唯一者被选中；同名最高分视为配置冲突并拒绝执行。
   - 匹配失败不会消耗本次开机的尝试机会。
4. **执行 payload**
   - 将所选配置对应的 `libtimer*.so` 复制到 `/data/local/tmp/98260AutoBreacher/timer`，在 shell
     用户下启动（设置 `AUTOBREACHER_APP_CLAIMED=1` 配合 App 原子创建的尝试锁）。
   - 实时读取 `run.log` 并轮询结果，最终校验 `uid=0`、SELinux 状态等。

内核偏移在编译期写入 payload（上游 `timer.c` 通过 `-DTARGET_OFFSETS_H="devices/<id>/offsets.h"`包含），JSON 中的 `offsets` 仅用于校验与展示，不会在运行时传给 payload。详见[docs/device-profiles.md](docs/device-profiles.md)。

---

## 支持的设备配置

当前内置配置（`app/src/main/assets/profiles/`）：

| 配置 ID | 设备 | 状态 |
|---|---|---|
| `pudding` | Xiaomi 17（中国大陆版） | ✅ 已实机验证 |
| `pudding-global` | Xiaomi 17（国际版 / HyperOS 4.0.1.0.XPCMIXM.D01） | 未实机验证 |
| `xuanyuan` | Xiaomi 15 Ultra（xuanyuan / haotian / miro） | ✅ 已实机验证 |
| `aurora` | Xiaomi 14 Ultra（HyperOS 3） | 未实机验证 |
| `flourite` | Redmi Note 15 Pro+ 5G（HyperOS 3） | 未实机验证 |
| `iolite` | Redmi Note 17 Pro 5G（HyperOS 3） | 未实机验证 |
| `lapis` / `lapis-hyperos4` | Redmi Note 15 Pro 5G（HyperOS 3 / 4） | 未实机验证 |
| `rothko` / `rothko-hyperos4` | Redmi K70 Ultra / Xiaomi 14T Pro（HyperOS 3 / 4） | 未实机验证 |
| `zorn` / `zorn-eea` | Redmi K80 / POCO F7 Pro（HyperOS 4 中国版 / EEA） | 未实机验证 |
| `hongkong` / `hongkong-os4036` | Xiaomi 18 Pro / 18 Pro Max（HyperOS 4 / OS4.0.36） | 未实机验证 |
| `lhasa` | Xiaomi 18 Fold / Pad 9 Pro Max（HyperOS 4） | 未实机验证 |

未实机验证的配置在界面与日志中会有明确警示，但仍可执行；请先在自有设备上完成只读检查。
新增设备配置的步骤见 [docs/device-profiles.md](docs/device-profiles.md) 第 4 节。

---

## 环境要求

- Android 12+（`minSdk 31`），`targetSdk 34`
- `arm64-v8a` 设备
- 执行通道二选一：
  - **Shizuku**（`moe.shizuku.privileged.api` 或 `com.hamondev.shevery`）已启动并授予本应用权限；
  - 或已安装**本机 ADB 通道**（需要先通过一次临时 root 安装，并在 SU 管理器中授予本应用 root 权限）。
- 需安装任一支持 `ksud late-load` 的 **KernelSU 系 SU 管理器**：KernelSU、KernelSU Next、SukiSU
  Ultra、MKSU、BakaSU / ReSukiSU（或自带 `libksud.so` 的同系包）。payload 默认使用编译期写入的
  `KSU_PACKAGE`（`xuanyuan` 为 BakaSU / ReSukiSU `com.resukisu.resukisu`，其余为 KernelSU
  `me.weishu.kernelsu`）；若默认包未安装，应用会自动选择已安装的可用管理器，并通过环境变量
  `AUTOBREACHER_KSU_PACKAGE` / `AUTOBREACHER_KSU_KMI` 覆盖后传给 payload。完全未检测到可用管理器时
  exploit 最后一步会失败并可能留下 parked 进程，应用预检会阻止执行（不消耗本次开机尝试机会）。
- **APatch / SKRoot / Magisk 不能作为加载目标**：它们不走 KernelSU 的 `ksud late-load`（APatch /
  Magisk 需修补 boot），安装着也不会被选用。

---

## 构建

需要 JDK 17、Android SDK（compileSdk 34 / build-tools 34.0.0）。仓库已包含 Gradle Wrapper（Gradle 8.7）。

```powershell
# 在项目根目录
gradlew.bat assembleDebug

# 安装到设备
adb install -r app/build/outputs/apk/debug/app-debug.apk
```

### Release

推送 `v*` 标签（如 `v1.0.0`）会触发 `.github/workflows/release.yml`，自动构建签名 APK 并创建 GitHub Release
（需在仓库 Secrets 中配置 `KEYSTORE_BASE64`、`KEYSTORE_PASSWORD`、`KEY_ALIAS`、`KEY_PASSWORD`）。

本地构建 release 包时通过环境变量 `KEYSTORE_PATH`、`KEYSTORE_PASSWORD`、`KEY_ALIAS`、`KEY_PASSWORD`
提供签名信息，并可覆盖版本号：

```powershell
gradlew.bat assembleRelease -PversionName=1.0.0 -PversionCode=1
```

---

## 使用

1. **首次使用**
   - 启动 Shizuku 并授权本应用（主页“Shizuku”行可显示运行/授权状态），或使用已安装的本机 ADB 通道；
   - 在底部“偏移配置”页确认“当前匹配”显示为本机对应配置（核对匹配条件与评分）；
   - 点击主页 **“立即获取 Root”**，等待 payload 执行完成（约 1–3 分钟），根据结果面板查看
     UID / SELinux / 校验结果。
2. **安装 ADB 启动通道**（可选，推荐）
   - 获取临时 Root 后，使用 SU 管理器为本应用授予 root 权限，点击 **“安装 ADB 启动通道”**；
   - 安装后重启设备仍可通过本机 ADB 通道（`127.0.0.1:5555`）获取 Root，无需 Shizuku；
   - 可在“连接与通道”中重新安装或删除通道（删除会移除本应用 ADB 公钥、端口属性、电池优化白名单、
     timer 副本与保存的 ADB 密钥，并关闭开机自动恢复 Root）。
3. **开机自动恢复 Root**（可选，有风险）
   - 需要先安装 ADB 启动通道；开启时会弹出 bootloop 风险确认；
   - 开机解锁后自动执行，失败同样遵守单次开机尝试锁。
4. **失败保护**
   - 界面显示“本次开机已锁定 / parked”时**不要重复运行或强杀驻留进程**，直接重启设备即可；
   - 仅在需要清除 parked 状态时使用“硬重启设备”功能（会强制中断运行中的任务）。

---

## 项目结构

```
98260AutoBreacher/
├── app/src/main/
│   ├── assets/profiles/*.json          # 设备偏移配置（匹配条件 + 偏移常量 + payload 文件名）
│   ├── jniLibs/arm64-v8a/libtimer*.so  # 按配置编译的 aarch64 payload
│   ├── java/com/cve98260/autobreacher/
│   │   ├── MainActivity.java           # Material 3 主界面（主页 / 偏移配置 / 日志）
│   │   ├── DeviceProfiles.java         # 配置加载、校验、设备匹配与评分
│   │   ├── EnvironmentChecker.java     # 预检：Root/parked/通道/SU 管理器
│   │   ├── ExploitRunner.java          # 等待稳定、启动 payload、读取日志、结果校验
│   │   ├── ShizukuHelper.java          # Shizuku 通道与 root 模式启动 Shizuku
│   │   ├── AdbLocal.java / AdbKey.java # 本机 ADB 协议客户端与 RSA 密钥
│   │   ├── AutoRootService.java / BootReceiver.java  # 开机自动恢复 Root
│   │   ├── AppState.java / AppLog.java / LogAdapter.java / UiFormatter.java
│   └── res/                            # 布局、主题、字符串、图标
├── docs/device-profiles.md             # 偏移配置格式、匹配规则与新增设备流程
└── build.gradle / settings.gradle
```

---

## 注意事项

- **不要伪造偏移或复用其它内核的 payload**：错误的内核地址写入可能触发 panic、重启或设备无法进入
  系统。`offsets` 必须与编译该 `.so` 时使用的 `offsets.h` 一致；修改 JSON 中的数值不会改变
  payload 行为，必须重新编译 `.so`。
- **单次开机只有一次 exploit 尝试机会**：一旦启动 payload，尝试锁即写入，失败后需重启设备。
- **临时 Root**：重启后失效，需要重新获取（或开启开机自动恢复 Root / 安装 ADB 通道）。
- 当前未实现 payload 的哈希校验；如果并行构建或替换了 `libtimer*.so`，请重新确认其与对应 `offsets.h` 一致。
- **SU 管理器需为 KernelSU 系**：payload 最终通过 `ksud late-load` 加载 `kernelsu.ko`，只适用于
  KernelSU 系管理器（KernelSU / KernelSU Next / SukiSU Ultra / MKSU / BakaSU / ReSukiSU 或自带
  `libksud.so` 的同系包）；所选管理器的内置 ko 需覆盖当前内核的 KMI（即配置里的 `ksu_kmi`）。
  APatch / SKRoot / Magisk 不适用。找不到可用管理器时预检会阻止执行（手动路径可选择“仍要继续”，
  但会消耗本次开机尝试机会）。
- 仅限自有设备与合法授权场景使用；由此产生的一切风险由使用者自行承担。

---

## 依赖、参考与致谢

### 上游 exploit 与致谢

本项目的 payload（`libtimer*.so`，由上游 `src/timer.c` 编译）及偏移推导工作直接基于以下项目：

- **[Dream-Rainy/CVE-2026-98260](https://github.com/Dream-Rainy/CVE-2026-98260)**
  —— 其 CVE-2026-98260 移植（含多设备构建布局）是本项目 payload 的直接基础；`src/timer.c` 及 `build.ps1` 编译参数均沿用自该项目。
- **[MVN123123123123123/chillets-laboratory](https://github.com/MVN123123123123123/chillets-laboratory)**
  —— Chillets Lab；`assets/profiles/*.json` 中的多设备偏移常量与 `src/devices/*/offsets.h`取自其 `conf/<kernel>.conf` 配置（经 QEMU F1–F11 校验），覆盖 `aurora`、`flourite`、`hongkong`、`iolite`、`lapis`、`lhasa`、`rothko`、`zorn`、`xuanyuan` 等设备。

以上移植与多设备偏移最终源自：

- **[YuKongA/CVE-2026-98260](https://github.com/YuKongA/CVE-2026-98260)**
  —— CVE-2026-98260 原始 exploit。核心设计（tracefs 泄漏 → order-1 slab 回收 → `rb_erase` 零写 → 伪造 cred → `ksud late-load`）、locker / RCU barn / PCP 预热机制与喷雾均出自该项目。

验证目标内核时还参考了：

- **[JoinChang/ghostlock-oneplus](https://github.com/JoinChang/ghostlock-oneplus)**
  —— SELinux policy 修复顺序、保持 permissive 直到 KernelSU 就绪再恢复 enforcing、UMH root 与 capabilities 的关系。
- **[ylh440104/InfinityCore-Android-CVE-2026-98260](https://github.com/ylh440104/InfinityCore-Android-CVE-2026-98260)**
  —— RCU barn 冲刷、oracle、PCP 预热。

### 运行时依赖

- **[Shizuku](https://github.com/RikkaApps/Shizuku)**（`dev.rikka.shizuku:api` / `dev.rikka.shizuku:provider` 13.1.5）—— shell 执行通道与 root 模式启动 Shizuku。
- **[AndroidX AppCompat](https://developer.android.com/jetpack/androidx/releases/appcompat)** 1.6.1
- **[Material Components for Android](https://github.com/material-components/material-components-android)** 1.12.0——Material Design 3 界面。
- **Android NDK r29**（`clang`，`aarch64-linux-android35`）——编译 `timer.c` payload。
- AOSP ADB 协议参考——`AdbLocal.java` 实现最小化的 ADB host 协议（CNXN / AUTH / OPEN / WRTE / CLSE）。
- **KernelSU 系 SU 管理器**（KernelSU、KernelSU Next、SukiSU Ultra、MKSU、BakaSU / ReSukiSU 等）
  —— `ksud late-load` 加载目标与 root 授权管理；运行时可通过环境变量覆盖 payload 默认的
  `KSU_PACKAGE` / `KSU_KMI`。
- 上游修复提交参考：[`d9ae467e617c`](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/commit/?id=d9ae467e617ca29b825493a362bf0d75ad5f4ac3)（6.12.112 起引入 `posixtimer_exec`）。
