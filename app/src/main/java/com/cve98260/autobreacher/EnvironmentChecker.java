package com.cve98260.autobreacher;

import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileReader;
import java.util.ArrayList;
import java.util.List;

/**
 * Startup and pre-exploit environment verification:
 *  - the system must not already have root / a late-loaded KernelSU;
 *  - no exploit attempt or parked process may exist for the current boot;
 *  - a shell transport (Shizuku with permission, or the local ADB channel) must work;
 *  - at least one supported SU manager should be installed.
 */
final class EnvironmentChecker {
    static final String REMOTE_DIR = "/data/local/tmp/98260AutoBreacher";

    /** Ordered by relevance to the bundled payload (BakaSU / ReSukiSU first). */
    static final String[][] SU_MANAGERS = {
            {"BakaSU / ReSukiSU", "com.resukisu.resukisu"},
            {"KernelSU", "me.weishu.kernelsu"},
            {"KernelSU Next", "com.rifsxd.ksunext"},
            {"SukiSU Ultra", "com.sukisu.ultra"},
            {"MKSU", "io.github.a13e300.mksu"},
            {"APatch", "me.bmax.apatch"},
            {"SKRoot", "com.linux.permissionmanager"},
            {"Magisk", "com.topjohnwu.magisk"},
            {"Magisk Alpha", "io.github.vvb2060.magisk"},
    };

    static final class Status {
        String bootId = "";
        boolean ksuLoaded;
        String rootReason = "";
        boolean parked;
        String parkedReason = "";
        boolean exploitRunning;
        boolean suManagerInstalled;
        String suManagerSummary = "";
        String suManagerPackage = "";
        boolean shizukuAlive;
        boolean shizukuGranted;
        boolean shizukuReady;
        boolean channelConfigured;
        boolean channelReady;
        int channelState = CHANNEL_NONE;
        boolean probeOk;

        static final int CHANNEL_NONE = 0;
        static final int CHANNEL_READY = 1;
        static final int CHANNEL_KEY_UNAUTHORIZED = 2;
        static final int CHANNEL_UNREACHABLE = 3;
        String probeDetail = "";

        boolean blocked() {
            return ksuLoaded || parked || exploitRunning;
        }

        boolean transportReady() {
            return shizukuReady || channelReady;
        }
    }

    static final class Probe {
        String bootId = "";
        boolean rootLoaded;
        String rootWhy = "";
        boolean lockFile;
        boolean parkedProcess;
        boolean parkedFlag;
        boolean running;
        boolean done;

        boolean attempted() {
            return lockFile || parkedProcess || parkedFlag;
        }

        String rootReason() {
            if ("kernelsu".equals(rootWhy)) {
                return "检测到 kernelsu 模块";
            }
            if ("su".equals(rootWhy)) {
                return "检测到 su 可执行文件";
            }
            return "检测到 root 痕迹";
        }

        String parkedReason() {
            StringBuilder sb = new StringBuilder();
            if (lockFile) {
                sb.append("存在本次开机的 exploit 尝试锁");
            }
            if (parkedProcess) {
                if (sb.length() > 0) {
                    sb.append("、");
                }
                sb.append("存在 parked 的 timer 进程");
            }
            if (sb.length() == 0) {
                return "本次开机已经尝试过 exploit";
            }
            return sb.toString();
        }
    }

    /**
     * Runs under the shell user (Shizuku or the local ADB channel). The lock
     * file name matches the one created by the payload's own single-attempt
     * guard: {@code <REMOTE_DIR>/fake.<boot_id>.lock}.
     */
    static final String PROBE_COMMAND =
            "export PATH=/system/bin:/system/xbin:/sbin:$PATH; "
                    + "B=$(cat /proc/sys/kernel/random/boot_id 2>/dev/null | tr -d '\\r\\n'); "
                    + "echo \"BOOT=$B\"; "
                    + "R=0; RW=; "
                    + "if [ -e /sys/module/kernelsu ] || grep -q '^kernelsu ' /proc/modules 2>/dev/null; then "
                    + "R=1; RW=kernelsu; "
                    + "elif command -v su >/dev/null 2>&1; then R=1; RW=su; fi; "
                    + "echo \"ROOT=$R\"; echo \"ROOT_WHY=$RW\"; "
                    + "P=0; PW=; T=0; "
                    + "if [ -n \"$B\" ] && [ -e \"" + REMOTE_DIR + "/fake.$B.lock\" ]; then "
                    + "P=1; PW=lock; fi; "
                    + "if ps -A -o NAME 2>/dev/null | grep -qx 'timer' "
                    + "|| pidof timer >/dev/null 2>&1; then "
                    + "T=1; P=1; if [ -n \"$PW\" ]; then PW=\"$PW,proc\"; else PW=proc; fi; fi; "
                    + "echo \"TIMER=$T\"; "
                    + "echo \"PARKED=$P\"; echo \"PARKED_WHY=$PW\"; "
                    + "N=0; "
                    + "if [ -f \"" + REMOTE_DIR + "/run.log\" ] && "
                    + "grep -qE 'parking|KSU_MISSING|no successful plant|fake cred write failed|selinux write failed|guard: exploit already attempted|guard: kernelsu already loaded|guard: cannot|guard: empty boot_id' \""
                    + REMOTE_DIR + "/run.log\" 2>/dev/null; then N=1; fi; "
                    + "RUN=0; "
                    + "if [ \"$R\" = \"0\" ] && [ \"$T\" = \"1\" ] && [ \"$N\" = \"0\" ]; then RUN=1; fi; "
                    + "echo \"RUNNING=$RUN\"; "
                    + "echo PROBE_DONE";

    private EnvironmentChecker() {
    }

    static Probe parseProbe(String output) {
        Probe p = new Probe();
        if (output == null) {
            return p;
        }
        for (String raw : output.split("\n")) {
            String line = raw.trim();
            if (line.isEmpty()) {
                continue;
            }
            if (line.startsWith("BOOT=")) {
                p.bootId = line.substring(5).trim();
            } else if (line.equals("ROOT=1")) {
                p.rootLoaded = true;
            } else if (line.startsWith("ROOT_WHY=")) {
                p.rootWhy = line.substring(9).trim();
            } else if (line.equals("RUNNING=1")) {
                p.running = true;
            } else if (line.equals("PARKED=1")) {
                p.parkedFlag = true;
            } else if (line.startsWith("PARKED_WHY=")) {
                String why = line.substring(11).trim();
                if (why.contains("lock")) {
                    p.lockFile = true;
                }
                if (why.contains("proc")) {
                    p.parkedProcess = true;
                }
            } else if (line.equals("PROBE_DONE")) {
                p.done = true;
            }
        }
        return p;
    }

    static Status check(Context ctx) {
        Status st = new Status();
        st.bootId = AppState.bootId();

        // Local checks work without any shell channel.
        String localRoot = localRootReason();
        if (!localRoot.isEmpty()) {
            st.ksuLoaded = true;
            st.rootReason = localRoot;
        }
        if (AppState.isFakeAttemptedThisBoot(ctx) || autoAttemptedThisBoot(ctx)) {
            st.parked = true;
            st.parkedReason = "本次开机已经执行过 exploit（App 记录）";
        }

        List<String[]> managers = installedSuManagers(ctx);
        st.suManagerInstalled = !managers.isEmpty();
        if (st.suManagerInstalled) {
            StringBuilder names = new StringBuilder();
            for (String[] m : managers) {
                if (names.length() > 0) {
                    names.append("、");
                }
                names.append(m[0]);
            }
            st.suManagerSummary = names.toString();
            st.suManagerPackage = managers.get(0)[1];
        } else {
            st.suManagerSummary = "未安装";
        }

        st.shizukuAlive = ShizukuHelper.isBinderAlive();
        st.shizukuGranted = ShizukuHelper.hasPermission();
        st.shizukuReady = st.shizukuAlive && st.shizukuGranted;

        String port = AppState.systemProperty("persist.adb.tcp.port");
        boolean propSet = port != null
                && String.valueOf(AdbLocal.DEFAULT_PORT).equals(port.trim());
        st.channelConfigured = AppState.isChannelInstalled(ctx) || propSet;
        if (st.channelConfigured) {
            AdbLocal.Result ar = ExploitRunner.adb(ctx, "echo CHANNEL_OK", 4000);
            if (ar.ok() && ar.output != null && ar.output.contains("CHANNEL_OK")) {
                st.channelReady = true;
                st.channelState = Status.CHANNEL_READY;
                if (!AppState.isChannelInstalled(ctx)) {
                    AppState.setChannelInstalled(ctx, true);
                }
            } else if (ar.needsAuthorization) {
                st.channelState = Status.CHANNEL_KEY_UNAUTHORIZED;
            } else {
                st.channelState = Status.CHANNEL_UNREACHABLE;
            }
        }

        // Shell probe: prefer Shizuku, fall back to the local ADB channel.
        String probeOut = null;
        String probeErr = null;
        if (st.shizukuReady) {
            ShizukuHelper.ExecResult sr = ShizukuHelper.exec(PROBE_COMMAND, 6000);
            if (sr.error == null) {
                probeOut = sr.output;
            } else {
                probeErr = sr.error;
            }
        }
        if (probeOut == null && st.channelReady) {
            AdbLocal.Result ar = ExploitRunner.adb(ctx, PROBE_COMMAND, 6000);
            if (ar.ok()) {
                probeOut = ar.output;
            } else {
                probeErr = ar.needsAuthorization
                        ? "ADB 通道未授权"
                        : (ar.error != null ? ar.error : "ADB 通道不可达");
            }
        }

        if (probeOut != null) {
            Probe p = parseProbe(probeOut);
            st.probeOk = p.done;
            if (p.rootLoaded && !st.ksuLoaded) {
                st.ksuLoaded = true;
                st.rootReason = p.rootReason();
            }
            if (p.running) {
                st.exploitRunning = true;
            }
            if (p.attempted()) {
                st.parked = true;
                if (st.parkedReason.isEmpty()) {
                    st.parkedReason = p.parkedReason();
                } else {
                    st.parkedReason = st.parkedReason + "、" + p.parkedReason();
                }
            }
        } else if (st.shizukuReady || st.channelReady) {
            st.probeDetail = probeErr == null ? "预检未返回结果" : probeErr;
        } else {
            st.probeDetail = "无可用 shell 通道，仅完成本地检查";
        }
        if (ExploitRunner.isRunning()) {
            st.exploitRunning = true;
        }
        /* An in-flight exploit still holds the guard lock and a live timer
         * process; it is not a parked failure until the payload logs a
         * terminal state. */
        if (st.exploitRunning) {
            st.parked = false;
            st.parkedReason = "";
        }
        if (!st.ksuLoaded && AppState.isRootLoadedThisBoot(ctx)) {
            st.ksuLoaded = true;
            st.rootReason = "本次开机已成功加载 KernelSU";
        }
        /* A loaded KernelSU is the final state, even though the successful
         * attempt also leaves the guard lock and (when a plant missed) a
         * parked timer process.  Never report that as a failed parked boot. */
        if (st.ksuLoaded) {
            st.parked = false;
            st.parkedReason = "";
        }
        return st;
    }

    static boolean autoAttemptedThisBoot(Context ctx) {
        String boot = AppState.bootId();
        if (boot.isEmpty()) {
            return false;
        }
        return boot.equals(AppState.prefs(ctx).getString(AppState.KEY_LAST_BOOT, ""));
    }

    private static String localRootReason() {
        try {
            if (new File("/sys/module/kernelsu").exists()) {
                return "检测到 /sys/module/kernelsu";
            }
        } catch (Throwable ignored) {
        }
        try (BufferedReader r = new BufferedReader(new FileReader("/proc/modules"))) {
            String line;
            while ((line = r.readLine()) != null) {
                if (line.startsWith("kernelsu ")) {
                    return "检测到 kernelsu 内核模块";
                }
            }
        } catch (Throwable ignored) {
        }
        String[] suPaths = {
                "/system/bin/su", "/system/xbin/su", "/sbin/su", "/debug_ramdisk/su"
        };
        for (String path : suPaths) {
            try {
                if (new File(path).exists()) {
                    return "检测到 " + path;
                }
            } catch (Throwable ignored) {
            }
        }
        return "";
    }

    static List<String[]> installedSuManagers(Context ctx) {
        List<String[]> found = new ArrayList<>();
        PackageManager pm = ctx.getPackageManager();
        for (String[] manager : SU_MANAGERS) {
            try {
                if (pm.getPackageInfo(manager[1], 0) != null) {
                    found.add(manager);
                }
            } catch (Throwable ignored) {
            }
        }
        return found;
    }

    static String suManagerName(String pkg) {
        if (pkg == null) {
            return "";
        }
        for (String[] manager : SU_MANAGERS) {
            if (manager[1].equals(pkg)) {
                return manager[0];
            }
        }
        return pkg;
    }

    static boolean hasLaunchIntent(Context ctx, String pkg) {
        if (pkg == null || pkg.isEmpty()) {
            return false;
        }
        try {
            return ctx.getPackageManager().getLaunchIntentForPackage(pkg) != null;
        } catch (Throwable ignored) {
            return false;
        }
    }

    static boolean openSuManager(Context ctx, String pkg) {
        PackageManager pm = ctx.getPackageManager();
        List<String> candidates = new ArrayList<>();
        if (pkg != null && !pkg.isEmpty()) {
            candidates.add(pkg);
        }
        for (String[] manager : SU_MANAGERS) {
            if (!candidates.contains(manager[1])) {
                candidates.add(manager[1]);
            }
        }
        for (String candidate : candidates) {
            try {
                Intent intent = pm.getLaunchIntentForPackage(candidate);
                if (intent != null) {
                    intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                    ctx.startActivity(intent);
                    return true;
                }
            } catch (Throwable ignored) {
            }
        }
        return false;
    }
}
