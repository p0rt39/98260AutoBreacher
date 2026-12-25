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
        static final int ROOT_NONE = 0;
        static final int ROOT_KSU = 1;
        static final int ROOT_SU = 2;
        static final int ROOT_RECORD = 3;

        String bootId = "";
        boolean ksuLoaded;
        int rootSource = ROOT_NONE;
        String rootReason = "";
        boolean parked;
        String parkedReason = "";
        boolean parkedByAppRecord;
        boolean parkedByAutoRecord;
        boolean parkedByLockFile;
        boolean parkedByTimerProc;
        boolean parkedByFlag;
        String parkedTimerPid = "";
        String parkedLogMarker = "";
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
        String rootDetail = "";
        boolean lockFile;
        String lockPath = "";
        boolean parkedProcess;
        String timerPid = "";
        boolean parkedFlag;
        String logMarker = "";
        boolean running;
        boolean done;

        boolean attempted() {
            return lockFile || parkedProcess || parkedFlag;
        }

        String rootReason() {
            String detail = rootDetail.isEmpty() ? "" : "（" + rootDetail + "）";
            if ("kernelsu".equals(rootWhy)) {
                return "检测到 kernelsu 模块" + detail;
            }
            if ("su".equals(rootWhy)) {
                return "检测到 su 可执行文件" + detail;
            }
            return "检测到 root 痕迹" + detail;
        }

        String parkedReason() {
            StringBuilder sb = new StringBuilder();
            if (lockFile) {
                sb.append("本次开机的尝试锁文件存在");
                if (!lockPath.isEmpty()) {
                    sb.append("（").append(lockPath).append("）");
                }
            }
            if (parkedProcess) {
                if (sb.length() > 0) {
                    sb.append("；");
                }
                sb.append("存在 parked 的 timer 进程");
                if (!timerPid.isEmpty()) {
                    sb.append("（pid=").append(timerPid).append("）");
                }
            }
            if (sb.length() > 0 && !logMarker.isEmpty()) {
                sb.append("；run.log 出现终态标记：").append(logMarker);
            }
            if (sb.length() == 0) {
                if (parkedFlag) {
                    sb.append("探测报告 PARKED=1（未给出具体证据）");
                } else {
                    sb.append("本次开机已经尝试过 exploit（未找到具体证据）");
                }
            }
            return sb.toString();
        }
    }

    /**
     * Runs under the shell user (Shizuku or the local ADB channel). The lock
     * file {@code <REMOTE_DIR>/fake.<boot_id>.lock} is created by the app's
     * launch step before the unmodified upstream payload starts; the payload
     * itself has no single-attempt guard, so the probe relies on this file,
     * a live timer process, and the payload's terminal log lines.
     */
    static final String PROBE_COMMAND =
            "export PATH=/system/bin:/system/xbin:/sbin:$PATH; "
                    + "B=$(cat /proc/sys/kernel/random/boot_id 2>/dev/null | tr -d '\\r\\n'); "
                    + "echo \"BOOT=$B\"; "
                    + "R=0; RW=; RD=; "
                    + "if [ -e /sys/module/kernelsu ]; then R=1; RW=kernelsu; RD=/sys/module/kernelsu; "
                    + "elif grep -q '^kernelsu ' /proc/modules 2>/dev/null; then R=1; RW=kernelsu; RD=/proc/modules; "
                    + "elif SP=$(command -v su 2>/dev/null) && [ -n \"$SP\" ]; then R=1; RW=su; RD=$SP; fi; "
                    + "echo \"ROOT=$R\"; echo \"ROOT_WHY=$RW\"; echo \"ROOT_DETAIL=$RD\"; "
                    + "P=0; PW=; T=0; L=0; LP=\"" + REMOTE_DIR + "/fake.$B.lock\"; "
                    + "if [ -n \"$B\" ] && [ -e \"$LP\" ]; then P=1; PW=lock; L=1; fi; "
                    + "TP=$(pidof timer 2>/dev/null | tr ' ' ','); "
                    + "if [ -n \"$TP\" ] || ps -A -o NAME 2>/dev/null | grep -qx 'timer'; then "
                    + "T=1; P=1; if [ -n \"$PW\" ]; then PW=\"$PW,proc\"; else PW=proc; fi; fi; "
                    + "echo \"LOCK=$L\"; echo \"LOCK_PATH=$LP\"; "
                    + "echo \"TIMER=$T\"; echo \"TIMER_PID=$TP\"; "
                    + "LM=$(grep -m1 -oE 'parking, do not kill|KSU_MISSING|no successful plant|fake cred write failed|selinux write failed' \"" + REMOTE_DIR + "/run.log\" 2>/dev/null); "
                    + "echo \"LOG_MARKER=$LM\"; "
                    + "echo \"PARKED=$P\"; echo \"PARKED_WHY=$PW\"; "
                    + "N=0; "
                    + "if [ -n \"$LM\" ]; then N=1; fi; "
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
            } else if (line.startsWith("ROOT_DETAIL=")) {
                p.rootDetail = line.substring(12).trim();
            } else if (line.equals("LOCK=1")) {
                p.lockFile = true;
            } else if (line.startsWith("LOCK_PATH=")) {
                p.lockPath = line.substring(10).trim();
            } else if (line.startsWith("TIMER_PID=")) {
                p.timerPid = line.substring(10).trim();
            } else if (line.startsWith("LOG_MARKER=")) {
                p.logMarker = line.substring(11).trim();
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
        int localSource = localRootSource();
        String localRoot = localRootReason();
        if (!localRoot.isEmpty()) {
            st.ksuLoaded = true;
            st.rootSource = localSource;
            st.rootReason = localRoot;
        }
        boolean fakeRecord = AppState.isFakeAttemptedThisBoot(ctx);
        boolean autoRecord = autoAttemptedThisBoot(ctx);
        if (fakeRecord || autoRecord) {
            st.parked = true;
            st.parkedByAppRecord = fakeRecord;
            st.parkedByAutoRecord = autoRecord;
            StringBuilder why = new StringBuilder();
            if (fakeRecord) {
                why.append("App 记录：本次开机已占用单次尝试（fake_attempt_boot=当前 boot）");
            }
            if (autoRecord) {
                if (why.length() > 0) {
                    why.append("；");
                }
                why.append("App 记录：本次开机自动 root 已执行（last_auto_boot=当前 boot）");
            }
            st.parkedReason = why.toString();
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
                st.rootSource = "su".equals(p.rootWhy) ? Status.ROOT_SU : Status.ROOT_KSU;
                st.rootReason = p.rootReason();
            }
            if (p.running) {
                st.exploitRunning = true;
            }
            if (p.attempted()) {
                st.parked = true;
                st.parkedByLockFile = p.lockFile;
                st.parkedByTimerProc = p.parkedProcess;
                st.parkedByFlag = p.parkedFlag;
                if (!p.timerPid.isEmpty()) {
                    st.parkedTimerPid = p.timerPid;
                }
                if (!p.logMarker.isEmpty()) {
                    st.parkedLogMarker = p.logMarker;
                }
                String why = p.parkedReason();
                if (st.parkedReason.isEmpty()) {
                    st.parkedReason = why;
                } else if (!st.parkedReason.contains(why)) {
                    st.parkedReason = st.parkedReason + "；" + why;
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
        /* An in-flight exploit still holds the attempt lock and a live timer
         * process; it is not a parked failure until the payload logs a
         * terminal state. */
        if (st.exploitRunning) {
            clearParked(st);
        }
        if (!st.ksuLoaded && AppState.isRootLoadedThisBoot(ctx)) {
            st.ksuLoaded = true;
            st.rootSource = Status.ROOT_RECORD;
            st.rootReason = "本次开机已成功加载 KernelSU";
        }
        /* A loaded KernelSU is the final state, even though the successful
         * attempt also leaves the attempt lock and (when a plant missed) a
         * parked timer process.  Never report that as a failed parked boot. */
        if (st.ksuLoaded) {
            clearParked(st);
        }
        return st;
    }

    private static void clearParked(Status st) {
        st.parked = false;
        st.parkedReason = "";
        st.parkedByAppRecord = false;
        st.parkedByAutoRecord = false;
        st.parkedByLockFile = false;
        st.parkedByTimerProc = false;
        st.parkedByFlag = false;
        st.parkedTimerPid = "";
        st.parkedLogMarker = "";
    }

    private static int localRootSource() {
        try {
            if (new File("/sys/module/kernelsu").exists()) {
                return Status.ROOT_KSU;
            }
        } catch (Throwable ignored) {
        }
        try (BufferedReader r = new BufferedReader(new FileReader("/proc/modules"))) {
            String line;
            while ((line = r.readLine()) != null) {
                if (line.startsWith("kernelsu ")) {
                    return Status.ROOT_KSU;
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
                    return Status.ROOT_SU;
                }
            } catch (Throwable ignored) {
            }
        }
        return Status.ROOT_NONE;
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
