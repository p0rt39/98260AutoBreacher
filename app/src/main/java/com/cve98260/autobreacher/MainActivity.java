package com.cve98260.autobreacher;

import android.Manifest;
import android.app.Activity;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.graphics.Typeface;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.view.View;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.Switch;
import android.widget.TextView;

import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import rikka.shizuku.Shizuku;

public final class MainActivity extends Activity {
    private static final int REQ_NOTIFICATIONS = 100;
    private static final int REQ_SHIZUKU = 200;

    private final Handler main = new Handler(Looper.getMainLooper());
    private final ExecutorService worker = Executors.newSingleThreadExecutor();
    private final StringBuilder log = new StringBuilder();

    private TextView statusView;
    private TextView logView;
    private Button installBtn;
    private Button rootBtn;
    private Button openShizukuBtn;
    private Button refreshBtn;
    private Switch autoSwitch;
    private Switch autoShizukuSwitch;

    private volatile boolean busy;
    private boolean pendingShizukuRun;
    private boolean suppressAuto;

    private final Shizuku.OnBinderReceivedListener binderReceived = () -> {
        appendLog("[shizuku] 已连接 Shizuku 服务");
        refreshStatus();
    };

    private final Shizuku.OnBinderDeadListener binderDead = () -> {
        appendLog("[shizuku] Shizuku 服务断开");
        refreshStatus();
    };

    private final Shizuku.OnRequestPermissionResultListener permissionListener =
            (requestCode, grantResult) -> {
                if (requestCode != REQ_SHIZUKU) {
                    return;
                }
                if (!pendingShizukuRun) {
                    return;
                }
                pendingShizukuRun = false;
                if (grantResult == PackageManager.PERMISSION_GRANTED) {
                    appendLog("[shizuku] 权限已授予");
                    startExploitNow();
                } else {
                    appendLog("[-] Shizuku 权限被拒绝");
                    if (AppState.isChannelInstalled(this)) {
                        appendLog("[+] 回退到本机 ADB 通道");
                        startExploitNow();
                    }
                }
            };

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(buildUi());

        if (Build.VERSION.SDK_INT >= 33
                && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS)
                != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(new String[]{Manifest.permission.POST_NOTIFICATIONS},
                    REQ_NOTIFICATIONS);
        }

        try {
            Shizuku.addBinderReceivedListenerSticky(binderReceived, main);
            Shizuku.addBinderDeadListener(binderDead, main);
            Shizuku.addRequestPermissionResultListener(permissionListener, main);
        } catch (Throwable t) {
            appendLog("[-] Shizuku 初始化失败: " + t);
        }

        AppState.setAutoEnabled(this, AppState.isAutoEnabled(this));
        suppressAuto = true;
        autoSwitch.setChecked(AppState.isAutoEnabled(this));
        autoShizukuSwitch.setChecked(AppState.isAutoStartShizuku(this));
        suppressAuto = false;

        appendLog("98260 AutoBreacher / xuanyuan");
        appendLog(ExploitRunner.deviceInfo());
        String old = AppState.lastLog(this);
        if (!old.isEmpty()) {
            appendLog("--- 上次日志 ---");
            appendLog(old);
        }
        refreshStatus();
    }

    @Override
    protected void onResume() {
        super.onResume();
        refreshStatus();
    }

    private View buildUi() {
        ScrollView scroll = new ScrollView(this);
        scroll.setFillViewport(true);

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(dp(20), dp(24), dp(20), dp(24));
        root.setBackgroundColor(Color.rgb(245, 245, 245));

        TextView title = new TextView(this);
        title.setText("98260 AutoBreacher");
        title.setTextSize(24);
        title.setTypeface(Typeface.DEFAULT_BOLD);
        title.setTextColor(Color.rgb(13, 71, 161));
        root.addView(title);

        TextView subtitle = new TextView(this);
        subtitle.setText("Xiaomi 15 Ultra / xuanyuan · kernel 6.6.118");
        subtitle.setTextSize(13);
        subtitle.setTextColor(Color.DKGRAY);
        root.addView(subtitle);

        statusView = new TextView(this);
        statusView.setTypeface(Typeface.MONOSPACE);
        statusView.setTextSize(12);
        statusView.setTextColor(Color.rgb(33, 33, 33));
        statusView.setPadding(0, dp(12), 0, dp(12));
        root.addView(statusView);

        installBtn = makeButton("1. 安装自动启动通道（需要当前 root）");
        installBtn.setOnClickListener(v -> runInstallChannel());
        root.addView(installBtn);

        rootBtn = makeButton("2. 立即获取 Root");
        rootBtn.setOnClickListener(v -> runRootNow());
        root.addView(rootBtn);

        openShizukuBtn = makeButton("打开 Shizuku 管理器");
        openShizukuBtn.setOnClickListener(v -> openShizukuManager());
        root.addView(openShizukuBtn);

        autoSwitch = new Switch(this);
        autoSwitch.setText("开机自动恢复 Root");
        autoSwitch.setTextSize(16);
        autoSwitch.setTextColor(Color.rgb(33, 33, 33));
        autoSwitch.setPadding(0, dp(8), 0, dp(8));
        autoSwitch.setOnCheckedChangeListener((buttonView, isChecked) -> {
            if (suppressAuto) {
                return;
            }
            AppState.setAutoEnabled(MainActivity.this, isChecked);
            appendLog("开机自动恢复: " + (isChecked ? "开启" : "关闭"));
            if (isChecked && !AppState.isChannelInstalled(MainActivity.this)) {
                appendLog("提示：尚未安装自动启动通道，请先执行第 1 步。");
            }
            refreshStatus();
        });
        root.addView(autoSwitch);

        autoShizukuSwitch = new Switch(this);
        autoShizukuSwitch.setText("获取 Root 后自动启动 Shizuku");
        autoShizukuSwitch.setTextSize(16);
        autoShizukuSwitch.setTextColor(Color.rgb(33, 33, 33));
        autoShizukuSwitch.setPadding(0, dp(8), 0, dp(8));
        autoShizukuSwitch.setOnCheckedChangeListener((buttonView, isChecked) -> {
            if (suppressAuto) {
                return;
            }
            AppState.setAutoStartShizuku(MainActivity.this, isChecked);
            appendLog("获取 Root 后自动启动 Shizuku: " + (isChecked ? "开启" : "关闭"));
            refreshStatus();
        });
        root.addView(autoShizukuSwitch);

        refreshBtn = makeButton("刷新状态");
        refreshBtn.setOnClickListener(v -> refreshStatus());
        root.addView(refreshBtn);

        TextView note = new TextView(this);
        note.setText("说明：\n"
                + "• 首次使用：先启动 Shizuku（打开 Shizuku 管理器，用无线调试或 root 启动），返回后点“立即获取 Root”；App 会自动申请 Shizuku 权限。\n"
                + "• 也可以先安装本机 ADB 通道；安装通道需要当前有 root，安装后即使 Shizuku 未运行也可通过本机 ADB 手动获取 Root。\n"
                + "• “获取 Root 后自动启动 Shizuku”会在 root/KernelSU 加载成功后用 root 拉起 Shizuku 服务。\n"
                + "• exploit 失败并 park 后不要重复运行或 kill 进程，直接重启。\n"
                + "• 仅在自有设备上使用；这是临时 root，重启后需要重新加载。");
        note.setTextSize(12);
        note.setTextColor(Color.DKGRAY);
        note.setPadding(0, dp(12), 0, dp(12));
        root.addView(note);

        logView = new TextView(this);
        logView.setTypeface(Typeface.MONOSPACE);
        logView.setTextSize(11);
        logView.setTextColor(Color.rgb(33, 33, 33));
        logView.setBackgroundColor(Color.WHITE);
        logView.setPadding(dp(12), dp(12), dp(12), dp(12));
        logView.setTextIsSelectable(true);
        root.addView(logView, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));

        scroll.addView(root);
        return scroll;
    }

    private Button makeButton(String label) {
        Button b = new Button(this);
        b.setText(label);
        b.setAllCaps(false);
        b.setTextSize(15);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.topMargin = dp(6);
        lp.bottomMargin = dp(6);
        b.setLayoutParams(lp);
        return b;
    }

    private int dp(int v) {
        return Math.round(v * getResources().getDisplayMetrics().density);
    }

    private void updateButtons() {
        installBtn.setEnabled(!busy);
        rootBtn.setEnabled(!busy && !pendingShizukuRun);
        openShizukuBtn.setEnabled(!busy);
        refreshBtn.setEnabled(!busy);
        autoSwitch.setEnabled(!busy);
        autoShizukuSwitch.setEnabled(!busy);
    }

    private void refreshStatus() {
        if (statusView == null) {
            return;
        }
        updateButtons();
        String shizuku = ShizukuHelper.describeState();
        String base = "设备: " + Build.DEVICE + " / " + Build.MODEL
                + "\nBuild: " + Build.DISPLAY
                + "\nShizuku: " + shizuku
                + (ShizukuHelper.isManagerInstalled(this) ? "" : " (未安装)")
                + "\n通道: " + (AppState.isChannelInstalled(this) ? "已安装" : "未安装")
                + "  port=" + AppState.systemProperty("persist.adb.tcp.port")
                + "\n自动恢复: " + (AppState.isAutoEnabled(this) ? "开启" : "关闭")
                + " · Root 后启动 Shizuku: " + (AppState.isAutoStartShizuku(this) ? "开启" : "关闭")
                + "\n最近结果: " + (AppState.lastResult(this).isEmpty()
                ? "(无)" : AppState.lastResult(this));
        statusView.setText(base + "\nRoot: 检测中...");
        worker.execute(() -> {
            boolean ksu = ExploitRunner.isKsuLoaded(this);
            String root = ksu ? "KernelSU 已加载" : "未加载";
            if (ksu) {
                String v = ExploitRunner.verifyRoot(this);
                if (!v.isEmpty()) {
                    root += " (" + v.replace("\n", " | ") + ")";
                }
            }
            final String finalRoot = root;
            main.post(() -> {
                if (!isFinishing()) {
                    statusView.setText(base + "\nRoot: " + finalRoot);
                }
            });
        });
    }

    private void runInstallChannel() {
        if (busy) {
            return;
        }
        busy = true;
        updateButtons();
        appendLog("=== 安装自动启动通道（需要 root）===");
        worker.execute(() -> {
            String out = ExploitRunner.installChannel(this);
            main.post(() -> {
                appendLog(out);
                if (out.contains("DONE")) {
                    appendLog("[+] 通道安装完成。建议重启一次测试自动恢复。");
                } else {
                    appendLog("[-] 通道安装失败：请确认当前已有 root（BakaSU 已加载）。");
                }
                busy = false;
                updateButtons();
                refreshStatus();
            });
        });
    }

    private void openShizukuManager() {
        if (ShizukuHelper.openManager(this)) {
            appendLog("已打开 Shizuku 管理器。启动 Shizuku 服务后返回本 App。");
        } else {
            appendLog("[-] 未找到 Shizuku 管理器（moe.shizuku.privileged.api）。");
        }
    }

    private void runRootNow() {
        if (busy || pendingShizukuRun) {
            return;
        }
        if (ShizukuHelper.isBinderAlive()) {
            if (ShizukuHelper.hasPermission()) {
                startExploitNow();
            } else {
                pendingShizukuRun = true;
                updateButtons();
                appendLog("请求 Shizuku 权限...");
                ShizukuHelper.requestPermission(REQ_SHIZUKU);
            }
            return;
        }
        if (AppState.isChannelInstalled(this)) {
            startExploitNow();
            return;
        }
        appendLog("[-] Shizuku 未运行，且未安装本机 ADB 通道。");
        appendLog("请先打开 Shizuku 管理器启动服务（无线调试或 root），返回后再点“立即获取 Root”。");
        if (!ShizukuHelper.openManager(this)) {
            appendLog("[-] 未找到 Shizuku 管理器。");
        }
    }

    private void startExploitNow() {
        if (busy) {
            return;
        }
        busy = true;
        updateButtons();
        appendLog("=== 立即获取 Root ===");
        worker.execute(() -> ExploitRunner.runOnce(this, new ExploitRunner.Listener() {
            @Override
            public void onLog(String line) {
                main.post(() -> appendLog(line));
            }

            @Override
            public void onDone(boolean success, String message) {
                main.post(() -> {
                    appendLog((success ? "[+] " : "[-] ") + message);
                    AppState.setLastResult(MainActivity.this, message);
                    AppState.saveLastLog(MainActivity.this, log.toString());
                    busy = false;
                    updateButtons();
                    refreshStatus();
                });
            }
        }));
    }

    private void appendLog(String text) {
        if (Looper.myLooper() != Looper.getMainLooper()) {
            main.post(() -> appendLog(text));
            return;
        }
        if (text == null || text.isEmpty()) {
            return;
        }
        log.append(text).append('\n');
        if (log.length() > 24000) {
            log.delete(0, log.length() - 20000);
        }
        logView.setText(log.toString());
    }

    @Override
    protected void onDestroy() {
        try {
            Shizuku.removeBinderReceivedListener(binderReceived);
            Shizuku.removeBinderDeadListener(binderDead);
            Shizuku.removeRequestPermissionResultListener(permissionListener);
        } catch (Throwable ignored) {
        }
        worker.shutdownNow();
        super.onDestroy();
    }
}
