package com.cve98260.autobreacher;

import android.content.Context;
import android.content.Intent;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.os.Build;
import android.util.Log;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.lang.reflect.Method;
import java.util.concurrent.TimeUnit;

import rikka.shizuku.Shizuku;
import rikka.shizuku.ShizukuRemoteProcess;

/**
 * Shizuku shell transport plus the optional "start Shizuku with root after
 * obtaining root" helper. Shizuku itself must already be running when an app
 * wants to use it; root mode is how this app can bring it up after loading KSU.
 */
final class ShizukuHelper {
    private static final String TAG = "98260AutoBreacher";
    private static final String[] SHIZUKU_PACKAGES = {
            "moe.shizuku.privileged.api",
            "com.hamondev.shevery"
    };

    static final class ExecResult {
        String output = "";
        String error = null;
    }

    private ShizukuHelper() {
    }

    static boolean isBinderAlive() {
        try {
            return Shizuku.pingBinder();
        } catch (Throwable t) {
            return false;
        }
    }

    static boolean hasPermission() {
        try {
            return isBinderAlive()
                    && Shizuku.checkSelfPermission() == PackageManager.PERMISSION_GRANTED;
        } catch (Throwable t) {
            return false;
        }
    }

    static boolean isReady() {
        return isBinderAlive() && hasPermission();
    }

    static boolean requestPermission(int requestCode) {
        try {
            Shizuku.requestPermission(requestCode);
            return true;
        } catch (Throwable t) {
            Log.w(TAG, "Shizuku permission request failed", t);
            return false;
        }
    }

    /**
     * Shizuku.newProcess is a hidden static API in Shizuku 13.1.5; call it
     * reflectively, the same way other shell-based apps do.
     */
    private static Process newProcess(String[] cmd, String[] env, String dir) throws Exception {
        Method m = Shizuku.class.getDeclaredMethod(
                "newProcess", String[].class, String[].class, String.class);
        m.setAccessible(true);
        return (Process) m.invoke(null, cmd, env, dir);
    }

    /** Starts a shell command and returns the live process for streaming. */
    static Process openProcess(String command) throws Exception {
        if (!isReady()) {
            throw new IllegalStateException("Shizuku 未运行或未授权");
        }
        return newProcess(
                new String[]{"/system/bin/sh", "-c", command},
                new String[0], "/data/local/tmp");
    }

    static ExecResult exec(String command, long timeoutMs) {
        ExecResult result = new ExecResult();
        if (!isReady()) {
            result.error = "Shizuku 未运行或未授权";
            return result;
        }
        Process p = null;
        try {
            p = newProcess(
                    new String[]{"/system/bin/sh", "-c", command},
                    new String[0], "/data/local/tmp");
            final StringBuilder out = new StringBuilder();
            final StringBuilder err = new StringBuilder();
            final Process proc = p;
            Thread outThread = new Thread(() -> readStream(proc.getInputStream(), out), "shizuku-out");
            Thread errThread = new Thread(() -> readStream(proc.getErrorStream(), err), "shizuku-err");
            outThread.start();
            errThread.start();
            boolean finished;
            if (p instanceof ShizukuRemoteProcess) {
                finished = ((ShizukuRemoteProcess) p).waitForTimeout(timeoutMs, TimeUnit.MILLISECONDS);
            } else {
                finished = p.waitFor(timeoutMs, TimeUnit.MILLISECONDS);
            }
            if (!finished) {
                try {
                    p.destroy();
                } catch (Throwable ignored) {
                }
                result.error = "Shizuku command timeout";
            }
            outThread.join(1000);
            errThread.join(1000);
            result.output = (out.toString() + err.toString()).trim();
            return result;
        } catch (Throwable t) {
            result.error = "Shizuku exec: " + t;
            return result;
        } finally {
            if (p != null) {
                try {
                    p.destroy();
                } catch (Throwable ignored) {
                }
            }
        }
    }

    private static void readStream(java.io.InputStream stream, StringBuilder sink) {
        try (BufferedReader r = new BufferedReader(new InputStreamReader(stream, "UTF-8"))) {
            String line;
            while ((line = r.readLine()) != null) {
                sink.append(line).append('\n');
            }
        } catch (Throwable ignored) {
        }
    }

    static boolean openManager(Context ctx) {
        PackageManager pm = ctx.getPackageManager();
        for (String pkg : SHIZUKU_PACKAGES) {
            try {
                Intent intent = pm.getLaunchIntentForPackage(pkg);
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

    static ApplicationInfo findManager(Context ctx) {
        PackageManager pm = ctx.getPackageManager();
        for (String pkg : SHIZUKU_PACKAGES) {
            try {
                ApplicationInfo ai = pm.getApplicationInfo(pkg, 0);
                if (ai != null) {
                    return ai;
                }
            } catch (Throwable ignored) {
            }
        }
        return null;
    }

    static boolean isManagerInstalled(Context ctx) {
        return findManager(ctx) != null;
    }

    static String managerPackage(Context ctx) {
        ApplicationInfo ai = findManager(ctx);
        if (ai == null) {
            return "";
        }
        return ai.packageName;
    }

    /**
     * Starts the Shizuku server through root, using the starter copy embedded
     * in the manager APK (libshizuku.so on Android 12+). This is only called
     * after KSU has been loaded, so the app can use su.
     */
    static String startWithRoot(Context ctx) {
        if (isBinderAlive()) {
            return "Shizuku 已在运行";
        }
        ApplicationInfo ai = findManager(ctx);
        if (ai == null) {
            return "未安装 Shizuku 管理器";
        }
        String lib = ai.nativeLibraryDir + "/libshizuku.so";
        String apk = ai.sourceDir;
        String command = "if [ -x " + sq(lib) + " ]; then "
                + sq(lib) + " --apk=" + sq(apk) + "; "
                + "else /data/local/tmp/shizuku_starter --apk=" + sq(apk) + "; fi";
        Log.i(TAG, "starting Shizuku via root for " + ai.packageName);
        String out = ExploitRunner.runSu(command, 30000);
        if (out.startsWith("ERR:")) {
            return "Shizuku root 启动失败: " + out;
        }
        return "Shizuku root 启动完成" + (out.isEmpty() ? "" : ": " + out.replace('\n', ' '));
    }

    private static String sq(String value) {
        return "'" + value.replace("'", "'\\''") + "'";
    }

    static String describeState() {
        try {
            if (!isBinderAlive()) {
                return "未运行";
            }
            if (Shizuku.checkSelfPermission() == PackageManager.PERMISSION_GRANTED) {
                return "已授权";
            }
            return "运行中，未授权";
        } catch (Throwable t) {
            return "不可用: " + t.getClass().getSimpleName();
        }
    }
}
