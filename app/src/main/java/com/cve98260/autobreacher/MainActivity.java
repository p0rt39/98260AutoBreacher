package com.cve98260.autobreacher;

import android.Manifest;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.pm.PackageManager;
import android.content.res.ColorStateList;
import android.graphics.Color;
import android.graphics.drawable.Drawable;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.view.MenuItem;
import android.view.View;
import android.widget.ImageButton;
import android.widget.ImageView;
import android.widget.ScrollView;
import android.widget.TextView;

import androidx.appcompat.app.AppCompatActivity;

import com.google.android.material.appbar.MaterialToolbar;
import com.google.android.material.button.MaterialButton;
import com.google.android.material.card.MaterialCardView;
import com.google.android.material.chip.Chip;
import com.google.android.material.color.DynamicColors;
import com.google.android.material.color.MaterialColors;
import com.google.android.material.materialswitch.MaterialSwitch;
import com.google.android.material.progressindicator.CircularProgressIndicator;
import com.google.android.material.progressindicator.LinearProgressIndicator;
import com.google.android.material.snackbar.Snackbar;

import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import rikka.shizuku.Shizuku;

public final class MainActivity extends AppCompatActivity {
    private static final int REQ_NOTIFICATIONS = 100;
    private static final int REQ_SHIZUKU = 200;

    private final Handler main = new Handler(Looper.getMainLooper());
    private final ExecutorService worker = Executors.newSingleThreadExecutor();
    private final StringBuilder log = new StringBuilder();

    private MaterialToolbar toolbar;
    private MenuItem refreshItem;
    private MaterialCardView rootIconBadge;
    private ImageView rootIcon;
    private CircularProgressIndicator rootProgress;
    private TextView rootHeadline;
    private TextView rootSupporting;
    private Chip shizukuChip;
    private Chip channelChip;
    private MaterialButton rootBtn;
    private LinearProgressIndicator busyProgress;
    private TextView shizukuDetail;
    private TextView channelDetail;
    private MaterialButton installBtn;
    private MaterialButton openShizukuBtn;
    private MaterialSwitch autoSwitch;
    private MaterialSwitch autoShizukuSwitch;
    private TextView deviceValue;
    private TextView buildValue;
    private TextView kernelValue;
    private TextView rootVerifyValue;
    private TextView lastResultValue;
    private TextView logView;
    private ScrollView logScroll;
    private ImageButton copyLogBtn;
    private View guideHeader;
    private View guideBody;
    private ImageView guideArrow;

    private volatile boolean busy;
    private boolean pendingShizukuRun;
    private boolean suppressAuto;
    private boolean guideExpanded;
    private boolean logInitializing = true;
    private Boolean rootLoaded;
    private String rootVerify = "";
    private int statusSeq;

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
                if (requestCode != REQ_SHIZUKU || !pendingShizukuRun) {
                    return;
                }
                pendingShizukuRun = false;
                if (grantResult == PackageManager.PERMISSION_GRANTED) {
                    appendLog("[shizuku] 权限已授予");
                    startExploitNow();
                    return;
                }
                appendLog("[-] Shizuku 权限被拒绝");
                updateButtons();
                if (AppState.isChannelInstalled(this)) {
                    appendLog("[+] 回退到本机 ADB 通道");
                    startExploitNow();
                } else {
                    showSnackbar(R.string.hint_permission_denied);
                }
            };

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        DynamicColors.applyToActivityIfAvailable(this);
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_main);
        bindViews();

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

        String info = ExploitRunner.deviceInfo();
        populateDeviceInfo(info);

        logInitializing = true;
        appendLog("98260 AutoBreacher / xuanyuan");
        appendLog(info);
        String old = AppState.lastLog(this);
        if (!old.isEmpty()) {
            appendLog("--- 上次日志 ---");
            appendLog(old);
        }
        logInitializing = false;
        logScroll.scrollTo(0, 0);

        updateRootUi();
        updateButtons();
        refreshStatus();
    }

    @Override
    protected void onResume() {
        super.onResume();
        refreshStatus();
    }

    private void bindViews() {
        toolbar = findViewById(R.id.toolbar);
        rootIconBadge = findViewById(R.id.rootIconBadge);
        rootIcon = findViewById(R.id.rootIcon);
        rootProgress = findViewById(R.id.rootProgress);
        rootHeadline = findViewById(R.id.rootHeadline);
        rootSupporting = findViewById(R.id.rootSupporting);
        shizukuChip = findViewById(R.id.shizukuChip);
        channelChip = findViewById(R.id.channelChip);
        rootBtn = findViewById(R.id.rootBtn);
        busyProgress = findViewById(R.id.busyProgress);
        shizukuDetail = findViewById(R.id.shizukuDetail);
        channelDetail = findViewById(R.id.channelDetail);
        installBtn = findViewById(R.id.installBtn);
        openShizukuBtn = findViewById(R.id.openShizukuBtn);
        autoSwitch = findViewById(R.id.autoSwitch);
        autoShizukuSwitch = findViewById(R.id.autoShizukuSwitch);
        deviceValue = findViewById(R.id.deviceValue);
        buildValue = findViewById(R.id.buildValue);
        kernelValue = findViewById(R.id.kernelValue);
        rootVerifyValue = findViewById(R.id.rootVerifyValue);
        lastResultValue = findViewById(R.id.lastResultValue);
        logView = findViewById(R.id.logView);
        logScroll = findViewById(R.id.logScroll);
        copyLogBtn = findViewById(R.id.copyLogBtn);
        guideHeader = findViewById(R.id.guideHeader);
        guideBody = findViewById(R.id.guideBody);
        guideArrow = findViewById(R.id.guideArrow);

        refreshItem = toolbar.getMenu().findItem(R.id.action_refresh);
        if (refreshItem != null && refreshItem.getIcon() != null) {
            refreshItem.getIcon().setTint(themeColor(
                    com.google.android.material.R.attr.colorOnSurfaceVariant));
        }
        toolbar.setOnMenuItemClickListener(item -> {
            if (item.getItemId() == R.id.action_refresh) {
                refreshStatus();
                return true;
            }
            return false;
        });

        rootBtn.setOnClickListener(v -> runRootNow());
        installBtn.setOnClickListener(v -> runInstallChannel());
        openShizukuBtn.setOnClickListener(v -> openShizukuManager());
        copyLogBtn.setOnClickListener(v -> copyLog());
        guideHeader.setOnClickListener(v -> toggleGuide());

        autoSwitch.setOnCheckedChangeListener((buttonView, isChecked) -> {
            if (suppressAuto) {
                return;
            }
            AppState.setAutoEnabled(this, isChecked);
            appendLog("开机自动恢复: " + (isChecked ? "开启" : "关闭"));
            if (isChecked && !AppState.isChannelInstalled(this)) {
                String hint = getString(R.string.auto_channel_missing);
                appendLog("提示：" + hint);
                showSnackbar(hint);
            }
            refreshStatus();
        });

        autoShizukuSwitch.setOnCheckedChangeListener((buttonView, isChecked) -> {
            if (suppressAuto) {
                return;
            }
            AppState.setAutoStartShizuku(this, isChecked);
            appendLog("获取 Root 后自动启动 Shizuku: " + (isChecked ? "开启" : "关闭"));
            refreshStatus();
        });
    }

    private void populateDeviceInfo(String info) {
        String manufacturer = Build.MANUFACTURER == null ? "" : Build.MANUFACTURER;
        String model = Build.MODEL == null ? "" : Build.MODEL;
        String device = Build.DEVICE == null ? "" : Build.DEVICE;
        deviceValue.setText(getString(R.string.device_value_format,
                manufacturer, model, device));
        buildValue.setText(Build.DISPLAY == null
                ? getString(R.string.value_not_available) : Build.DISPLAY);
        String kernel = readInfoValue(info, "kernel=");
        kernelValue.setText(kernel.isEmpty()
                ? getString(R.string.value_not_available) : kernel);
    }

    private static String readInfoValue(String info, String key) {
        if (info == null) {
            return "";
        }
        for (String line : info.split("\n")) {
            if (line.startsWith(key)) {
                return line.substring(key.length()).trim();
            }
        }
        return "";
    }

    private int themeColor(int attrRes) {
        return MaterialColors.getColor(this, attrRes, Color.GRAY);
    }

    private void updateButtons() {
        if (rootBtn == null) {
            return;
        }
        boolean canAct = !busy;
        installBtn.setEnabled(canAct);
        openShizukuBtn.setEnabled(canAct);
        autoSwitch.setEnabled(canAct);
        autoShizukuSwitch.setEnabled(canAct);
        rootBtn.setEnabled(canAct && !pendingShizukuRun);
        if (busy) {
            rootBtn.setText(R.string.action_running);
        } else if (pendingShizukuRun) {
            rootBtn.setText(R.string.action_waiting_shizuku);
        } else {
            rootBtn.setText(R.string.action_get_root);
        }
        busyProgress.setVisibility(busy ? View.VISIBLE : View.GONE);
        if (refreshItem != null) {
            refreshItem.setEnabled(canAct);
            Drawable icon = refreshItem.getIcon();
            if (icon != null) {
                icon.setAlpha(canAct ? 255 : 96);
            }
        }
    }

    private void updateRootUi() {
        if (rootHeadline == null) {
            return;
        }
        int badgeColor;
        int iconTint;
        if (rootLoaded == null) {
            rootHeadline.setText(R.string.root_state_checking);
            rootSupporting.setText(R.string.root_desc_checking);
            rootIcon.setVisibility(View.INVISIBLE);
            rootProgress.setVisibility(View.VISIBLE);
            rootVerifyValue.setText(R.string.value_checking);
            badgeColor = themeColor(com.google.android.material.R.attr.colorSecondaryContainer);
            iconTint = themeColor(com.google.android.material.R.attr.colorOnSecondaryContainer);
        } else if (rootLoaded) {
            rootHeadline.setText(R.string.root_state_loaded);
            rootSupporting.setText(R.string.root_desc_loaded);
            rootIcon.setImageResource(R.drawable.ic_verified_24);
            rootIcon.setVisibility(View.VISIBLE);
            rootProgress.setVisibility(View.GONE);
            rootVerifyValue.setText(rootVerify.isEmpty()
                    ? getString(R.string.value_not_available) : rootVerify);
            badgeColor = themeColor(com.google.android.material.R.attr.colorPrimaryContainer);
            iconTint = themeColor(com.google.android.material.R.attr.colorOnPrimaryContainer);
        } else {
            rootHeadline.setText(R.string.root_state_not_loaded);
            rootSupporting.setText(R.string.root_desc_not_loaded);
            rootIcon.setImageResource(R.drawable.ic_lock_24);
            rootIcon.setVisibility(View.VISIBLE);
            rootProgress.setVisibility(View.GONE);
            rootVerifyValue.setText(R.string.value_not_available);
            badgeColor = themeColor(com.google.android.material.R.attr.colorSecondaryContainer);
            iconTint = themeColor(com.google.android.material.R.attr.colorOnSecondaryContainer);
        }
        rootIconBadge.setCardBackgroundColor(badgeColor);
        rootIcon.setImageTintList(ColorStateList.valueOf(iconTint));
    }

    private void updatePill(Chip chip, String text, boolean positive) {
        chip.setText(text);
        int bgAttr = positive
                ? com.google.android.material.R.attr.colorSecondaryContainer
                : com.google.android.material.R.attr.colorSurface;
        int fgAttr = positive
                ? com.google.android.material.R.attr.colorOnSecondaryContainer
                : com.google.android.material.R.attr.colorOnSurfaceVariant;
        chip.setChipBackgroundColor(ColorStateList.valueOf(themeColor(bgAttr)));
        chip.setTextColor(ColorStateList.valueOf(themeColor(fgAttr)));
    }

    private void refreshStatus() {
        if (rootHeadline == null) {
            return;
        }
        updateButtons();

        String shizuku = ShizukuHelper.describeState();
        boolean managerInstalled = ShizukuHelper.isManagerInstalled(this);
        boolean channelInstalled = AppState.isChannelInstalled(this);
        String portProp = AppState.systemProperty("persist.adb.tcp.port");
        String portText = portProp == null || portProp.isEmpty()
                ? getString(R.string.port_not_set) : portProp;

        shizukuDetail.setText(getString(R.string.shizuku_detail_format, shizuku,
                getString(managerInstalled
                        ? R.string.manager_installed : R.string.manager_not_installed)));
        channelDetail.setText(getString(channelInstalled
                        ? R.string.channel_detail_installed
                        : R.string.channel_detail_not_installed,
                AdbLocal.DEFAULT_PORT, portText));
        updatePill(shizukuChip, getString(R.string.pill_shizuku_format, shizuku),
                ShizukuHelper.isReady());
        updatePill(channelChip, getString(channelInstalled
                ? R.string.pill_channel_installed : R.string.pill_channel_not_installed),
                channelInstalled);

        String lastResult = AppState.lastResult(this);
        lastResultValue.setText(lastResult.isEmpty()
                ? getString(R.string.value_none) : lastResult);

        final int seq = ++statusSeq;
        rootLoaded = null;
        rootVerify = "";
        updateRootUi();
        worker.execute(() -> {
            boolean ksu = ExploitRunner.isKsuLoaded(this);
            String verify = "";
            if (ksu) {
                String v = ExploitRunner.verifyRoot(this);
                if (!v.isEmpty()) {
                    verify = v.replace("\n", " | ");
                }
            }
            final boolean finalKsu = ksu;
            final String finalVerify = verify;
            postUi(() -> {
                if (seq != statusSeq) {
                    return;
                }
                rootLoaded = finalKsu;
                rootVerify = finalVerify;
                updateRootUi();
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
            postUi(() -> {
                appendLog(out);
                boolean done = out.contains("DONE");
                if (done) {
                    appendLog("[+] 通道安装完成。建议重启一次测试自动恢复。");
                } else {
                    appendLog("[-] 通道安装失败：请确认当前已有 root（BakaSU 已加载）。");
                }
                busy = false;
                updateButtons();
                refreshStatus();
                showSnackbar(done
                        ? R.string.hint_channel_installed : R.string.hint_channel_failed);
            });
        });
    }

    private void openShizukuManager() {
        if (ShizukuHelper.openManager(this)) {
            appendLog("已打开 Shizuku 管理器。启动 Shizuku 服务后返回本 App。");
            showSnackbar(R.string.hint_manager_opened);
        } else {
            appendLog("[-] 未找到 Shizuku 管理器（moe.shizuku.privileged.api）。");
            showSnackbar(R.string.hint_manager_missing);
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
        showSnackbar(R.string.hint_no_channel);
        if (!ShizukuHelper.openManager(this)) {
            appendLog("[-] 未找到 Shizuku 管理器。");
            showSnackbar(R.string.hint_manager_missing);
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
                postUi(() -> {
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

    private void copyLog() {
        ClipboardManager clipboard =
                (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
        if (clipboard != null) {
            clipboard.setPrimaryClip(ClipData.newPlainText(
                    getString(R.string.app_name), log.toString()));
        }
        showSnackbar(R.string.log_copied);
    }

    private void toggleGuide() {
        guideExpanded = !guideExpanded;
        guideBody.setVisibility(guideExpanded ? View.VISIBLE : View.GONE);
        guideArrow.animate()
                .rotation(guideExpanded ? 180f : 0f)
                .setDuration(200)
                .start();
        guideHeader.setStateDescription(getString(guideExpanded
                ? R.string.state_expanded : R.string.state_collapsed));
    }

    private void appendLog(String text) {
        if (Looper.myLooper() != Looper.getMainLooper()) {
            main.post(() -> appendLog(text));
            return;
        }
        if (text == null || text.isEmpty() || logView == null) {
            return;
        }
        log.append(text).append('\n');
        if (log.length() > 24000) {
            log.delete(0, log.length() - 20000);
        }
        logView.setText(log.toString());
        if (!logInitializing) {
            logScroll.post(() -> logScroll.fullScroll(View.FOCUS_DOWN));
        }
    }

    private void postUi(Runnable action) {
        main.post(() -> {
            if (isFinishing() || isDestroyed()) {
                return;
            }
            action.run();
        });
    }

    private void showSnackbar(int messageRes) {
        showSnackbar(getString(messageRes));
    }

    private void showSnackbar(CharSequence message) {
        View root = findViewById(R.id.root);
        if (root != null) {
            Snackbar.make(root, message, Snackbar.LENGTH_SHORT).show();
        }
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
