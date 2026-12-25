# 设备偏移配置（Device Profiles）

CVE-2026-98260 的内核偏移常量是在编译期写入 payload 的（上游 `timer.c` 通过
`-DTARGET_OFFSETS_H="devices/<id>/offsets.h"` 包含对应设备的 `offsets.h`）。
为了让同一个 APK 支持多个设备/系统版本，本应用增加了按设备自动匹配配置的机制：

- `app/src/main/assets/profiles/*.json`：每个文件描述一个偏移配置、匹配条件以及对应的 payload 文件名。
- `app/src/main/jniLibs/arm64-v8a/libtimer*.so`：按配置编译出的 aarch64 payload。
- `DeviceProfiles.java`：启动/执行前读取并校验所有 JSON 配置，检测当前设备并选择最具体的配置。
- `ExploitRunner.java`：只使用被选中的配置对应的 payload；未匹配或不支持时拒绝执行。

> **重要：JSON 中的 `offsets` 不会在运行时传给 payload。**
> 它用于人工核对、格式校验和界面/日志展示；真正生效的是编译进
> `libtimer*.so` 的偏移值。修改 JSON 里的偏移数值不会改变 payload 行为，必须用
> 对应的 `offsets.h` 重新编译 `.so`。

---

## 1. 目录与加载

```
app/src/main/
├── assets/profiles/
│   ├── pudding.json
│   ├── pudding-global.json
│   └── xuanyuan.json
├── jniLibs/arm64-v8a/
│   ├── libtimer.so                      # xuanyuan
│   ├── libtimer_pudding.so              # pudding
│   └── libtimer_pudding_global.so       # pudding-global
└── java/com/cve98260/autobreacher/
    ├── DeviceProfiles.java
    └── ExploitRunner.java
```

- 加载时按文件名排序遍历 `assets/profiles/` 下所有 `.json` 文件。
- 解析或校验失败的文件会被跳过并记录错误；应用启动时会在运行日志中输出
  `[!] 偏移配置错误：...`。
- 同一配置 `id` 只保留字母序最先出现的那个，后续重复项会被跳过并报错。
- 设备属性和配置目录在进程生命周期内缓存；APK 更新后重新启动进程生效。

---

## 2. JSON Schema（`schema: 1`）

```json
{
  "schema": 1,
  "id": "pudding",
  "name": "Xiaomi 17 (中国大陆版 / pudding)",
  "status": "verified",
  "notes": "Upstream pudding profile. Verified end to end on hardware.",
  "payload": "libtimer_pudding.so",
  "match": {
    "devices": ["pudding"],
    "kernels": ["6.12.69-android16-6-g43b5ab7e247d-abogki561813157-4k"]
  },
  "offsets": {
    "device_name": "pudding",
    "kernel": "6.12.69-android16-6-g43b5ab7e247d-abogki561813157-4k",
    "static_timer_site": "0xffffffc0801f9338",
    "timer_site_low21": "0x1f9338",
    "copy_process_low21": "0xddad0",
    "task_alloc_bytes": "0x1840",
    "timer_alloc": "0x100",
    "timer_slab_objs": "0x20",
    "timer_node_off": "0x78",
    "fake_cred_off": "0x0",
    "cred_req": "0xb8",
    "cred_alloc": "0xc0",
    "selinux_state_static": "0xffffffc0827f9ba0",
    "panic_on_warn_static": "0xffffffc08254ade0",
    "off_task_cred": "0x900",
    "cred_uid_off": "0x8",
    "fullcap": "0x1ffffffffff",
    "root_user_static": "0xffffffc0825721f0",
    "init_user_ns_static": "0xffffffc082571f78",
    "init_ucounts_static": "0xffffffc082573b88",
    "init_groups_static": "0xffffffc0825736b8",
    "selinux_blob_off": "0x8",
    "selinux_sid_kernel": "0x1",
    "ksu_kmi": "android16-6.12",
    "ksu_package": "me.weishu.kernelsu"
  }
}
```

### 2.1 顶层字段

| 字段 | 类型 | 必填 | 说明 |
|---|---|---|---|
| `schema` | int | 是 | 必须为 `1`，其他值会导致该配置被拒绝。 |
| `id` | string | 是 | 配置唯一标识，需匹配 `[A-Za-z0-9][A-Za-z0-9._-]*`。 |
| `name` | string | 否 | 界面显示名称；缺省时回退为 `id`。 |
| `status` | string | 否 | 缺省 `unverified`。值为 `verified`（不区分大小写）时界面显示“已验证”并视为已实机验证；其他值都按“未实机验证”处理。 |
| `notes` | string | 否 | 备注。配置未验证时显示在界面中，并写入执行日志。 |
| `payload` | string | 是 | 位于 `nativeLibraryDir` 下的 payload 文件名，需匹配 `[A-Za-z0-9][A-Za-z0-9._-]*`，不能包含路径分隔符。对应 `app/src/main/jniLibs/arm64-v8a/` 下的 `.so` 文件必须真实存在，否则该配置不可用。 |
| `match` | object | 是 | 匹配条件，见 2.2。 |
| `offsets` | object | 是 | 偏移常量说明，见 2.3。 |

### 2.2 `match` 匹配条件

所有出现的条件之间是 **AND** 关系；每个字段的值可以是字符串或字符串数组
（数组不能为空，元素不能为空字符串）。出现未知字段会导致整个配置被拒绝。

| 字段（别名） | 匹配对象 | 大小写 | 分值 |
|---|---|---|---|
| `devices` (`device`) | 设备代号集合（`Build.DEVICE`、`ro.product.device`、`ro.product.vendor.device`、`ro.product.odm.device`、`ro.product.system.device`、`ro.product.product.device`、`ro.product.bootimage.device`、`ro.build.product`） | 忽略大小写（统一转小写） | 100 |
| `models` (`model`) | 机型集合（`Build.MODEL`、`ro.product.model`、`ro.product.vendor.model`、`ro.product.odm.model`、`ro.product.system.model`） | 忽略大小写 | 100 |
| `kernels` (`kernel`) | 内核 release（`os.version` 或 `/proc/version` 第 3 列）精确匹配 | 区分大小写 | 1000 |
| `kernel_regex` | 对内核 release 做整串正则匹配（Java `Pattern.matches`） | 区分大小写 | 600 |
| `android_releases` (`android_release`) | Android 版本集合（`Build.VERSION.RELEASE`、`ro.build.version.release`、`ro.build.version.release_or_codename`） | 区分大小写 | 100 |
| `builds` (`build`) | 构建号集合（`Build.DISPLAY`、`ro.build.display.id`、`ro.build.id`） | 区分大小写 | 400 |
| `build_regex` | 对构建号集合做整串正则匹配 | 区分大小写 | 250 |
| `fingerprints` (`fingerprint`) | 指纹集合（`Build.FINGERPRINT`、`ro.build.fingerprint`） | 区分大小写 | 500 |
| `fingerprint_regex` | 对指纹集合做整串正则匹配 | 区分大小写 | 300 |

**校验规则**

- `match` 中**至少**需要一项内核/版本相关条件：`kernels`、`kernel_regex`、
  `android_releases`、`builds`、`build_regex`、`fingerprints` 或 `fingerprint_regex`。
  只写 `devices` / `models` 的配置会被拒绝——仅凭设备代号匹配而内核不同，运行错误
  的 payload 可能破坏内核内存。
- 正则必须是合法 Java 正则表达式，且使用整串匹配（`matches()`），不是子串查找。
- 一个条件字段内只要存在命中项即视为该条件满足。

**选择与冲突**

- 对每个通过校验的配置求值，全部条件满足才进入候选；得分是该配置所有命中条件分值之和。
- 得分最高的配置被选中。
- 如果多个配置同时达到最高分，视为配置冲突：拒绝执行，并在日志和界面提示检查
  `assets/profiles` 配置。
- `kernels` 精确匹配（1000 分）优先于 `kernel_regex`（600 分），`builds`（400）优先于
  `build_regex`（250），`fingerprints`（500）优先于 `fingerprint_regex`（300）；写入越具体的
  配置越优先。

### 2.3 `offsets` 字段

所有值都必须是字符串（十六进制数必须写成 `"0x..."` 字符串，不能用 JSON 数字）。

必填的字符串字段：

- `device_name`
- `kernel`
- `ksu_kmi`
- `ksu_package`

必填的十六进制字段（使用 `Long.parseUnsignedLong` 解析，允许 64 位无符号值）：

- `static_timer_site`
- `timer_site_low21`
- `copy_process_low21`
- `task_alloc_bytes`
- `timer_alloc`
- `timer_slab_objs`
- `timer_node_off`
- `fake_cred_off`
- `cred_req`
- `cred_alloc`
- `selinux_state_static`
- `panic_on_warn_static`
- `off_task_cred`
- `cred_uid_off`
- `fullcap`
- `root_user_static`
- `init_user_ns_static`
- `init_ucounts_static`
- `init_groups_static`
- `selinux_blob_off`
- `selinux_sid_kernel`

其他规则：

- 如果 `match.kernels` 非空，`offsets.kernel` 必须等于 `match.kernels` 中的某一项。
- 允许存在额外的 `offsets` 字段（例如未来新增的可选宏），它们会被保留但不参与当前校验。
- `offsets` 仅在应用层做格式与一致性校验，不会传给 payload；务必保持与编译 payload
  时使用的 `offsets.h` 一致。

---

## 3. 运行时行为

- `ExploitRunner.runOnceInternal` 在占用“本次开机单次尝试锁”**之前**先调用
  `DeviceProfiles.select()`：
  - 未匹配到配置、配置冲突或 payload 文件缺失时，直接失败并提示“不支持的设备或系统版本”，
    **不会消耗本次开机的唯一一次尝试机会**。
  - 匹配成功时记录日志：`[profile] 匹配偏移配置：profile=<id> name=... status=... payload=... score=...`。
  - `status` 不是 `verified` 时额外输出 `[!] 该偏移配置尚未实机验证：...`。
- 启动 exploit 与 `installChannel()` 都会复制所选配置对应的 `payload`；不再硬编码
  `libtimer.so`。
- 底部导航新增独立的“偏移配置”页面（与“日志”并列）：
  - **当前匹配**：显示当前选择结果（已验证 / 未实机验证 / 未匹配 / 配置冲突 / payload 缺失）、配置 ID、payload、验证状态、匹配条件、评分、备注及配置加载错误；
  - **偏移常量**：列出当前选中配置的全部 `offsets` 键值；
  - **已加载配置**：列出所有配置及其验证状态、匹配条件，以及是否匹配当前设备与评分；
  - 右上角复制按钮可复制完整选择摘要；点击任一配置条目可复制该配置详情。

---

## 4. 新增设备配置

1. **确认设备信息**
   ```bash
   adb shell 'getprop ro.product.device; getprop ro.product.model; \
     getprop ro.build.display.id; getprop ro.build.fingerprint; \
     getprop ro.build.version.release; uname -r'
   ```
   `uname -r` 应与上游 `offsets.h` 中的 `DEVICE_KERNEL` 完全一致。

2. **准备偏移并编译 payload**

   在上游源码仓库（本工作区同级目录 `../CVE-2026-98260`）中新增
   `src/devices/<device-dir>/offsets.h`，参照已有设备头文件填写所有偏移宏，然后用
   NDK r29 的 clang 编译（与上游 `build.ps1` 参数一致）：

   ```powershell
   pwsh -File build.ps1 -Device <device-dir> -Out timer-<id>
   ```

   或直接调用 clang：

   ```powershell
   clang --target=aarch64-linux-android35 -I src `
     "-DTARGET_OFFSETS_H=`"devices/<device-dir>/offsets.h`"" `
     -O2 -std=gnu11 -static -fno-stack-protector -fno-pic `
     -ffunction-sections -fdata-sections src/timer.c -o timer-<id> `
     -Wl,--gc-sections -Wl,-s -Wl,--build-id=none -Wl,-z,norelro -pthread
   ```

   将产物复制到：

   ```
   app/src/main/jniLibs/arm64-v8a/libtimer_<id>.so
   ```

   > 文件必须位于 `jniLibs/arm64-v8a/` 且以 `.so` 结尾，Gradle 才会把它打包并解压到
   > `nativeLibraryDir`。本项目使用 `useLegacyPackaging = true`，payload 作为可执行文件
   > 从 `nativeLibraryDir` 复制到 `/data/local/tmp/98260AutoBreacher/timer` 运行。

3. **新增 JSON 配置**

   在 `app/src/main/assets/profiles/` 下创建 `<id>.json`，至少包含一项版本/内核条件，
   把 `offsets` 与 `offsets.h` 对齐，并将 `status` 设为 `"unverified"`。

4. **构建与只读验证**

   ```powershell
   gradlew.bat assembleDebug
   adb install -r app/build/outputs/apk/debug/app-debug.apk
   ```

   打开 App（暂不点击“立即获取 Root”）：

   - 切换到底部“偏移配置”页，检查“当前匹配”显示对应配置名称和“未实机验证”徽标，
     “已加载配置”中该配置标记为“当前选用”；
   - 检查运行日志开头的 `98260 AutoBreacher / <id>` 与 `[!]` 提示；
   - 点击右上角复制按钮，摘要中应包含 `profile=<id>`、`status=unverified`、
     `matched=device=...` 等字段，确认匹配条件命中正确。

5. **实机验证后再标记为已验证**

   按上游流程完成实机验证（只读阶段通过后再执行写入），确认稳定后把 JSON 的
   `status` 改为 `"verified"`，并在 `notes` 中记录验证环境与结论。

---

## 5. 注意事项

- **不要伪造偏移或复用其它内核的 payload**：错误的内核地址写入可能触发 panic、
  重启或设备无法进入系统。
- 未实机验证的配置（`unverified`）在界面和日志中会明确警示，但仍可被执行；请先在
  自有设备上完成只读检查。
- 单次开机只有一次 exploit 尝试机会；匹配失败不会消耗该机会，但一旦启动 payload，
  尝试锁即写入，失败后需重启设备。
- 当前未实现 payload 的哈希校验；如果并行构建/替换了 `libtimer*.so`，请重新确认
  其与对应 `offsets.h` 一致。
