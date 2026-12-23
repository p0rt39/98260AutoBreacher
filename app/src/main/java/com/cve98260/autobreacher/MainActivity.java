package com.cve98260.autobreacher;

import android.Manifest;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.DialogInterface;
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
import android.view.ViewTreeObserver;
import android.widget.Button;
import android.widget.ImageButton;
import android.widget.ImageView;
import android.widget.ScrollView;
import android.widget.TextView;

import androidx.activity.OnBackPressedCallback;
import androidx.appcompat.app.AlertDialog;
import androidx.appcompat.app.AppCompatActivity;
import androidx.core.widget.NestedScrollView;

import com.google.android.material.appbar.MaterialToolbar;
import com.google.android.material.bottomnavigation.BottomNavigationView;
import com.google.android.material.button.MaterialButton;
import com.google.android.material.card.MaterialCardView;
import com.google.android.material.chip.Chip;
import com.google.android.material.color.DynamicColors;
import com.google.android.material.color.MaterialColors;
import com.google.android.material.dialog.MaterialAlertDialogBuilder;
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

    private static final String STATE_LOG_PAGE = "log_page";

    private MaterialToolbar toolbar;
    private MenuItem refreshItem;
    private NestedScrollView mainScroll;
    private View logPage;
    private BottomNavigationView bottomNav;
    private MaterialCardView rootIconBadge;
    private ImageView rootIcon;
    private CircularProgressIndicator rootProgress;
    private TextView rootHeadline;
    private TextView rootSupporting;
    private static final int TONE_NEUTRAL = 0;
    private static final int TONE_POSITIVE = 1;
    private static final int TONE_WARNING = 2;

    private Chip shizukuStatus;
    private Chip channelStatus;
    private Chip suStatus;
    private MaterialButton rootBtn;
    private MaterialButton rebootBtn;
    private LinearProgressIndicator busyProgress;
    private TextView shizukuManagerValue;
    private TextView channelAddressValue;
    private TextView channelPortValue;
    private View suNameRow;
    private TextView suNameValue;
    private MaterialButton installBtn;
    private MaterialButton removeChannelBtn;
    private MaterialButton openShizukuBtn;
    private MaterialSwitch autoSwitch;
    private MaterialSwitch autoShizukuSwitch;
    private TextView deviceValue;
    private TextView deviceCodeValue;
    private TextView buildValue;
    private TextView kernelValue;
    private View rootVerifyBlock;
    private View rootUidRow;
    private View rootSelinuxRow;
    private View rootContextRow;
    private TextView rootUidValue;
    private TextView rootSelinuxValue;
    private TextView rootContextValue;
    private TextView lastResultValue;
    private TextView logView;
    private ScrollView logScroll;
    private ImageButton copyLogBtn;
    private ImageButton clearLogBtn;
    private View guideHeader;
    private View guideBody;
    private ImageView guideArrow;

    private volatile boolean busy;
    private boolean pendingShizukuRun;
    private boolean suppressAuto;
    private boolean guideExpanded;
    private boolean logInitializing = true;
    private boolean resumed;
    private boolean envLoaded;
    private EnvironmentChecker.Status env;
    private boolean statusRefreshing;
    private boolean statusRefreshPending;
    private RootCheck rootCheck;
    private int statusSeq;
    private boolean logPageShown;

    private final Runnable runningPoll = new Runnable() {
        @Override
        public void run() {
            if (resumed && !isFinishing() && !isDestroyed()) {
                refreshStatus();
            }
        }
    };

    private final OnBackPressedCallback logBackCallback = new OnBackPressedCallback(false) {
        @Override
        public void handleOnBackPressed() {
            bottomNav.setSelectedItemId(R.id.nav_main);
        }
    };

    private final Shizuku.OnBinderReceivedListener binderReceived = () -> {
        appendLog("[shizuku] 已连接 Shizuku 服务");
        refreshStatus();
    };

    private final Shizuku.OnBinderDeadListener binderDead = () -> {
        appendLog("[shizuku] Shizuku 服务断开");
        if (pendingShizukuRun) {
            pendingShizukuRun = false;
            appendLog("[-] Shizuku 已断开，取消等待授权");
        }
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
                    preflightAndRun();
                    return;
                }
                appendLog("[-] Shizuku 权限被拒绝");
                updateButtons();
                if (isChannelReadyNow()) {
                    appendLog("[+] 回退到本机 ADB 通道");
                    preflightAndRun();
                } else {
                    showSnackbar(R.string.hint_permission_denied);
                    refreshStatus();
                }
            };

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        DynamicColors.applyToActivityIfAvailable(this);
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_main);
        bindViews();
        getOnBackPressedDispatcher().addCallback(this, logBackCallback);
        logPageShown = savedInstanceState != null
                && savedInstanceState.getBoolean(STATE_LOG_PAGE, false);
        showPage(logPageShown);
        bottomNav.setSelectedItemId(logPageShown ? R.id.nav_log : R.id.nav_main);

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
        resumed = true;
        refreshStatus();
    }

    @Override
    protected void onPause() {
        resumed = false;
        main.removeCallbacks(runningPoll);
        super.onPause();
    }

    private void bindViews() {
        toolbar = findViewById(R.id.toolbar);
        mainScroll = findViewById(R.id.scroll);
        logPage = findViewById(R.id.logPage);
        bottomNav = findViewById(R.id.bottomNav);
        rootIconBadge = findViewById(R.id.rootIconBadge);
        rootIcon = findViewById(R.id.rootIcon);
        rootProgress = findViewById(R.id.rootProgress);
        rootHeadline = findViewById(R.id.rootHeadline);
        rootSupporting = findViewById(R.id.rootSupporting);
        shizukuStatus = findViewById(R.id.shizukuStatus);
        channelStatus = findViewById(R.id.channelStatus);
        suStatus = findViewById(R.id.suStatus);
        rootBtn = findViewById(R.id.rootBtn);
        rebootBtn = findViewById(R.id.rebootBtn);
        busyProgress = findViewById(R.id.busyProgress);
        shizukuManagerValue = findViewById(R.id.shizukuManagerValue);
        channelAddressValue = findViewById(R.id.channelAddressValue);
        channelPortValue = findViewById(R.id.channelPortValue);
        suNameRow = findViewById(R.id.suNameRow);
        suNameValue = findViewById(R.id.suNameValue);
        installBtn = findViewById(R.id.installBtn);
        removeChannelBtn = findViewById(R.id.removeChannelBtn);
        openShizukuBtn = findViewById(R.id.openShizukuBtn);
        autoSwitch = findViewById(R.id.autoSwitch);
        autoShizukuSwitch = findViewById(R.id.autoShizukuSwitch);
        deviceValue = findViewById(R.id.deviceValue);
        deviceCodeValue = findViewById(R.id.deviceCodeValue);
        buildValue = findViewById(R.id.buildValue);
        kernelValue = findViewById(R.id.kernelValue);
        rootVerifyBlock = findViewById(R.id.rootVerifyBlock);
        rootUidRow = findViewById(R.id.rootUidRow);
        rootSelinuxRow = findViewById(R.id.rootSelinuxRow);
        rootContextRow = findViewById(R.id.rootContextRow);
        rootUidValue = findViewById(R.id.rootUidValue);
        rootSelinuxValue = findViewById(R.id.rootSelinuxValue);
        rootContextValue = findViewById(R.id.rootContextValue);
        lastResultValue = findViewById(R.id.lastResultValue);
        logView = findViewById(R.id.logView);
        logScroll = findViewById(R.id.logScroll);
        copyLogBtn = findViewById(R.id.copyLogBtn);
        clearLogBtn = findViewById(R.id.clearLogBtn);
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

        bottomNav.setOnItemSelectedListener(item -> {
            int id = item.getItemId();
            if (id == R.id.nav_main) {
                showPage(false);
                return true;
            }
            if (id == R.id.nav_log) {
                showPage(true);
                return true;
            }
            return false;
        });

        rootBtn.setOnClickListener(v -> runRootNow());
        rebootBtn.setOnClickListener(v -> confirmReboot());
        installBtn.setOnClickListener(v -> runInstallChannel());
        removeChannelBtn.setOnClickListener(v -> runRemoveChannel());
        openShizukuBtn.setOnClickListener(v -> openShizukuManager());
        copyLogBtn.setOnClickListener(v -> copyLog());
        clearLogBtn.setOnClickListener(v -> clearLog());
        guideHeader.setOnClickListener(v -> toggleGuide());

        autoSwitch.setOnCheckedChangeListener((buttonView, isChecked) -> {
            if (suppressAuto) {
                return;
            }
            if (isChecked) {
                if (!AppState.isChannelInstalled(this)) {
                    setAutoSwitchChecked(false);
                    String hint = getString(R.string.auto_channel_missing);
                    appendLog("提示：" + hint);
                    showSnackbar(hint);
                    return;
                }
                confirmEnableAutoRoot();
                return;
            }
            AppState.setAutoEnabled(this, false);
            appendLog("开机自动恢复 Root: 关闭");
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

    private void showPage(boolean showLog) {
        logPageShown = showLog;
        logPage.setVisibility(showLog ? View.VISIBLE : View.GONE);
        mainScroll.setVisibility(showLog ? View.GONE : View.VISIBLE);
        logBackCallback.setEnabled(showLog);
        if (showLog) {
            scrollLogToBottom();
        }
    }

    private void scrollLogToBottom() {
        if (logScroll.getHeight() > 0) {
            logScroll.post(() -> logScroll.fullScroll(View.FOCUS_DOWN));
            return;
        }
        logScroll.getViewTreeObserver().addOnGlobalLayoutListener(
                new ViewTreeObserver.OnGlobalLayoutListener() {
                    @Override
                    public void onGlobalLayout() {
                        if (logScroll.getHeight() <= 0) {
                            return;
                        }
                        logScroll.getViewTreeObserver().removeOnGlobalLayoutListener(this);
                        logScroll.fullScroll(View.FOCUS_DOWN);
                    }
                });
    }

    private void populateDeviceInfo(String info) {
        String manufacturer = Build.MANUFACTURER == null ? "" : Build.MANUFACTURER;
        String model = Build.MODEL == null ? "" : Build.MODEL;
        String deviceName = (manufacturer + " " + model).trim();
        String device = Build.DEVICE == null ? "" : Build.DEVICE;
        deviceValue.setText(deviceName.isEmpty()
                ? getString(R.string.value_not_available) : deviceName);
        deviceCodeValue.setText(device.isEmpty()
                ? getString(R.string.value_not_available) : device);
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
        boolean runningNow = busy || (env != null && env.exploitRunning);
        boolean blocked = env != null && env.blocked();
        installBtn.setEnabled(canAct);
        removeChannelBtn.setEnabled(canAct
                && ((env != null && env.channelConfigured)
                        || AppState.isChannelInstalled(this)));
        openShizukuBtn.setEnabled(canAct);
        autoSwitch.setEnabled(canAct);
        autoShizukuSwitch.setEnabled(canAct);
        rebootBtn.setEnabled(ShizukuHelper.isReady()
                || (env != null && (env.ksuLoaded || env.channelReady)));
        rootBtn.setEnabled(canAct && !pendingShizukuRun && env != null && !blocked);
        if (runningNow) {
            rootBtn.setText(R.string.action_running);
        } else if (pendingShizukuRun) {
            rootBtn.setText(R.string.action_waiting_shizuku);
        } else if (blocked) {
            rootBtn.setText(env.ksuLoaded
                    ? R.string.action_root_disabled_loaded
                    : R.string.action_root_disabled_parked);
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
        updateRootUi();
    }

    private static final class RootCheck {
        String uid = "";
        String selinux = "";
        String context = "";

        boolean hasAny() {
            return !uid.isEmpty() || !selinux.isEmpty() || !context.isEmpty();
        }
    }

    private static RootCheck parseRootVerify(String raw) {
        RootCheck rc = new RootCheck();
        if (raw == null) {
            return rc;
        }
        for (String line : raw.split("\\r?\\n")) {
            String t = line.trim();
            if (t.isEmpty()) {
                continue;
            }
            if (t.startsWith("uid=")) {
                String token = t;
                int space = t.indexOf(' ');
                if (space > 0) {
                    token = t.substring(0, space);
                }
                rc.uid = formatUid(token);
                int ctx = t.indexOf(" context=");
                if (ctx >= 0) {
                    rc.context = t.substring(ctx + 9).trim();
                }
            } else if (t.equals("Enforcing") || t.equals("Permissive") || t.equals("Disabled")) {
                if (rc.selinux.isEmpty()) {
                    rc.selinux = t;
                }
            } else if ((t.startsWith("u:r:") || t.startsWith("u:object_r:"))
                    && rc.context.isEmpty()) {
                rc.context = t;
            }
        }
        return rc;
    }

    private static String formatUid(String token) {
        if (!token.startsWith("uid=")) {
            return token;
        }
        String rest = token.substring(4);
        int open = rest.indexOf('(');
        if (open > 0 && rest.endsWith(")")) {
            return rest.substring(0, open)
                    + " (" + rest.substring(open + 1, rest.length() - 1) + ")";
        }
        return rest;
    }

    private static void bindVerifyRow(View row, TextView value, String text) {
        if (row == null || value == null) {
            return;
        }
        boolean has = text != null && !text.isEmpty();
        row.setVisibility(has ? View.VISIBLE : View.GONE);
        if (has) {
            value.setText(text);
        }
    }

    private void updateRootUi() {
        if (rootHeadline == null) {
            return;
        }
        int badgeColor;
        int iconTint;
        int supportingColor = themeColor(com.google.android.material.R.attr.colorOnSurfaceVariant);
        String supporting = "";
        boolean showVerify = false;
        if (envLoaded && env != null && env.ksuLoaded) {
            rootHeadline.setText(R.string.root_state_loaded);
            supporting = env.rootReason;
            rootIcon.setImageResource(R.drawable.ic_verified_24);
            rootIcon.setVisibility(View.VISIBLE);
            rootProgress.setVisibility(View.GONE);
            badgeColor = themeColor(com.google.android.material.R.attr.colorPrimaryContainer);
            iconTint = themeColor(com.google.android.material.R.attr.colorOnPrimaryContainer);
            showVerify = true;
        } else if (busy || (env != null && env.exploitRunning)) {
            rootHeadline.setText(R.string.root_state_running);
            supporting = getString(R.string.root_desc_running);
            rootIcon.setVisibility(View.INVISIBLE);
            rootProgress.setVisibility(View.VISIBLE);
            badgeColor = themeColor(com.google.android.material.R.attr.colorSecondaryContainer);
            iconTint = themeColor(com.google.android.material.R.attr.colorOnSecondaryContainer);
        } else if (!envLoaded || env == null) {
            rootHeadline.setText(R.string.root_state_checking);
            rootIcon.setVisibility(View.INVISIBLE);
            rootProgress.setVisibility(View.VISIBLE);
            badgeColor = themeColor(com.google.android.material.R.attr.colorSecondaryContainer);
            iconTint = themeColor(com.google.android.material.R.attr.colorOnSecondaryContainer);
        } else if (env.parked) {
            rootHeadline.setText(R.string.root_state_blocked_parked);
            supporting = getString(R.string.root_desc_blocked_parked,
                    env.parkedReason.isEmpty()
                            ? getString(R.string.value_not_available) : env.parkedReason);
            rootIcon.setImageResource(R.drawable.ic_lock_24);
            rootIcon.setVisibility(View.VISIBLE);
            rootProgress.setVisibility(View.GONE);
            badgeColor = themeColor(com.google.android.material.R.attr.colorErrorContainer);
            iconTint = themeColor(com.google.android.material.R.attr.colorOnErrorContainer);
            supportingColor = themeColor(com.google.android.material.R.attr.colorError);
        } else {
            rootHeadline.setText(R.string.root_state_not_loaded);
            supporting = env.transportReady()
                    ? "" : getString(R.string.root_desc_no_transport);
            rootIcon.setImageResource(R.drawable.ic_lock_24);
            rootIcon.setVisibility(View.VISIBLE);
            rootProgress.setVisibility(View.GONE);
            badgeColor = themeColor(com.google.android.material.R.attr.colorSecondaryContainer);
            iconTint = themeColor(com.google.android.material.R.attr.colorOnSecondaryContainer);
        }
        rootSupporting.setText(supporting);
        rootSupporting.setVisibility(supporting.isEmpty() ? View.GONE : View.VISIBLE);
        rootSupporting.setTextColor(supportingColor);
        rootIconBadge.setCardBackgroundColor(badgeColor);
        rootIcon.setImageTintList(ColorStateList.valueOf(iconTint));

        boolean hasCheck = showVerify && rootCheck != null && rootCheck.hasAny();
        rootVerifyBlock.setVisibility(hasCheck ? View.VISIBLE : View.GONE);
        if (hasCheck) {
            bindVerifyRow(rootUidRow, rootUidValue, rootCheck.uid);
            bindVerifyRow(rootSelinuxRow, rootSelinuxValue, rootCheck.selinux);
            bindVerifyRow(rootContextRow, rootContextValue, rootCheck.context);
        }
    }

    private void setBadge(Chip chip, String text, int tone) {
        if (chip == null) {
            return;
        }
        chip.setText(text);
        int bgAttr;
        int fgAttr;
        if (tone == TONE_POSITIVE) {
            bgAttr = com.google.android.material.R.attr.colorPrimaryContainer;
            fgAttr = com.google.android.material.R.attr.colorOnPrimaryContainer;
        } else if (tone == TONE_WARNING) {
            bgAttr = com.google.android.material.R.attr.colorErrorContainer;
            fgAttr = com.google.android.material.R.attr.colorOnErrorContainer;
        } else {
            bgAttr = com.google.android.material.R.attr.colorSurfaceContainerHighest;
            fgAttr = com.google.android.material.R.attr.colorOnSurfaceVariant;
        }
        chip.setChipBackgroundColor(ColorStateList.valueOf(themeColor(bgAttr)));
        chip.setTextColor(ColorStateList.valueOf(themeColor(fgAttr)));
    }

    private void applyEnvStatus() {
        if (env == null) {
            return;
        }

        String shizukuState;
        int shizukuTone;
        if (!env.shizukuAlive) {
            shizukuState = getString(R.string.shizuku_state_stopped);
            shizukuTone = TONE_NEUTRAL;
        } else if (env.shizukuGranted) {
            shizukuState = getString(R.string.shizuku_state_granted);
            shizukuTone = TONE_POSITIVE;
        } else {
            shizukuState = getString(R.string.shizuku_state_unauthorized);
            shizukuTone = TONE_WARNING;
        }
        setBadge(shizukuStatus, shizukuState, shizukuTone);
        shizukuManagerValue.setText(ShizukuHelper.isManagerInstalled(this)
                ? R.string.state_installed : R.string.state_not_installed);

        String portProp = AppState.systemProperty("persist.adb.tcp.port");
        String portText = portProp == null || portProp.trim().isEmpty()
                ? getString(R.string.port_not_set) : portProp.trim();
        channelAddressValue.setText(getString(R.string.channel_address_format,
                AdbLocal.DEFAULT_PORT));
        channelPortValue.setText(portText);
        String channelState;
        int channelTone;
        if (env.channelState == EnvironmentChecker.Status.CHANNEL_READY) {
            channelState = getString(R.string.channel_state_ready);
            channelTone = TONE_POSITIVE;
        } else if (env.channelState == EnvironmentChecker.Status.CHANNEL_KEY_UNAUTHORIZED) {
            channelState = getString(R.string.channel_state_unauthorized);
            channelTone = TONE_WARNING;
        } else if (env.channelState == EnvironmentChecker.Status.CHANNEL_UNREACHABLE) {
            channelState = getString(R.string.channel_state_unreachable);
            channelTone = TONE_WARNING;
        } else {
            channelState = getString(R.string.channel_state_not_installed);
            channelTone = TONE_NEUTRAL;
        }
        setBadge(channelStatus, channelState, channelTone);

        setBadge(suStatus, env.suManagerInstalled
                        ? getString(R.string.state_installed)
                        : getString(R.string.state_not_installed),
                env.suManagerInstalled ? TONE_POSITIVE : TONE_WARNING);
        suNameRow.setVisibility(env.suManagerInstalled ? View.VISIBLE : View.GONE);
        if (env.suManagerInstalled) {
            suNameValue.setText(env.suManagerSummary);
        }
        updateRootUi();
    }

    private void refreshStatus() {
        if (rootHeadline == null) {
            return;
        }
        if (busy) {
            updateButtons();
            updateRootUi();
            return;
        }
        if (statusRefreshing) {
            statusRefreshPending = true;
            return;
        }
        updateButtons();
        String lastResult = AppState.lastResult(this);
        lastResultValue.setText(lastResult.isEmpty()
                ? getString(R.string.value_none) : lastResult);

        statusRefreshing = true;
        final int seq = ++statusSeq;
        worker.execute(() -> {
            EnvironmentChecker.Status st = EnvironmentChecker.check(this);
            RootCheck check = null;
            if (st.ksuLoaded && (st.shizukuReady || st.channelReady)) {
                String v = ExploitRunner.verifyRoot(this);
                if (v != null && !v.isEmpty() && !v.startsWith("ERR:")) {
                    RootCheck parsed = parseRootVerify(v);
                    if (parsed.hasAny()) {
                        check = parsed;
                    }
                }
            }
            final RootCheck finalCheck = check;
            postUi(() -> {
                statusRefreshing = false;
                if (seq == statusSeq) {
                    env = st;
                    envLoaded = true;
                    rootCheck = finalCheck;
                    applyEnvStatus();
                    updateButtons();
                    if (st.exploitRunning && !busy && resumed) {
                        main.removeCallbacks(runningPoll);
                        main.postDelayed(runningPoll, 2000);
                    } else {
                        main.removeCallbacks(runningPoll);
                    }
                }
                if (statusRefreshPending) {
                    statusRefreshPending = false;
                    refreshStatus();
                }
            });
        });
    }

    private boolean isChannelReadyNow() {
        if (env != null) {
            return env.channelReady;
        }
        return AppState.isChannelInstalled(this);
    }

    private void guideToShizuku() {
        appendLog("[-] 未检测到可用通道：Shizuku 未运行或未授权。");
        boolean hasManager = ShizukuHelper.isManagerInstalled(this);
        StringBuilder message = new StringBuilder(getString(R.string.guide_shizuku_message));
        if (env != null && env.channelConfigured && !env.channelReady) {
            message.append("\n\n").append(getString(R.string.guide_shizuku_channel_pending));
        }
        if (!hasManager) {
            message.append("\n\n").append(getString(R.string.guide_shizuku_no_manager));
        }
        MaterialAlertDialogBuilder builder = new MaterialAlertDialogBuilder(this)
                .setTitle(R.string.guide_shizuku_title)
                .setMessage(message)
                .setNegativeButton(R.string.action_cancel, null);
        if (hasManager) {
            builder.setPositiveButton(R.string.action_open_shizuku,
                    (dialog, which) -> openShizukuManager());
        } else {
            builder.setPositiveButton(R.string.action_ok, null);
        }
        builder.show();
    }

    private void showSuManagerMissingDialog() {
        new MaterialAlertDialogBuilder(this)
                .setTitle(R.string.dialog_su_missing_title)
                .setMessage(R.string.dialog_su_missing_message)
                .setNegativeButton(R.string.action_cancel, null)
                .setPositiveButton(R.string.action_continue_anyway, (dialog, which) -> {
                    appendLog("[!] 用户选择在未安装 SU 管理器的情况下继续。");
                    startExploitNow();
                })
                .show();
    }

    private void preflightAndRun() {
        if (busy) {
            return;
        }
        busy = true;
        updateButtons();
        appendLog("=== 执行前环境复检 ===");
        worker.execute(() -> {
            EnvironmentChecker.Status st = EnvironmentChecker.check(this);
            postUi(() -> {
                env = st;
                envLoaded = true;
                applyEnvStatus();
                if (st.ksuLoaded) {
                    appendLog("[-] 复检终止：系统已获取 Root / KernelSU 已加载（"
                            + st.rootReason + "），不能再次执行 exploit。");
                    busy = false;
                    updateButtons();
                    return;
                }
                if (st.exploitRunning) {
                    appendLog("复检终止：已有 exploit 正在执行，请等待完成。");
                    busy = false;
                    updateButtons();
                    return;
                }
                if (st.parked) {
                    appendLog("[-] 复检终止：" + st.parkedReason + "。请重启设备后再试。");
                    busy = false;
                    updateButtons();
                    return;
                }
                if (!st.transportReady()) {
                    appendLog("[-] 复检终止：Shizuku 未运行或未授权。");
                    busy = false;
                    updateButtons();
                    guideToShizuku();
                    return;
                }
                if (!st.probeOk) {
                    appendLog("[-] 复检终止：无法完成系统状态探测"
                            + (st.probeDetail.isEmpty() ? "" : "（" + st.probeDetail + "）"));
                    busy = false;
                    updateButtons();
                    return;
                }
                if (!st.suManagerInstalled) {
                    appendLog("[!] 未检测到 KernelSU / BakaSU 等 SU 管理器。");
                    busy = false;
                    updateButtons();
                    showSuManagerMissingDialog();
                    return;
                }
                appendLog("[+] 环境复检通过：未获取 Root、本次开机未尝试 exploit、通道可用、SU 管理器："
                        + st.suManagerSummary);
                busy = false;
                startExploitNow();
            });
        });
    }

    private void runInstallChannel() {
        if (busy) {
            return;
        }
        new MaterialAlertDialogBuilder(this)
                .setTitle(R.string.dialog_install_title)
                .setMessage(R.string.dialog_install_message)
                .setNegativeButton(R.string.action_cancel, null)
                .setPositiveButton(R.string.action_install_continue,
                        (dialog, which) -> checkRootAndInstall())
                .show();
    }

    private void checkRootAndInstall() {
        checkRootAndRun(false);
    }

    private void runRemoveChannel() {
        if (busy) {
            return;
        }
        new MaterialAlertDialogBuilder(this)
                .setTitle(R.string.dialog_remove_title)
                .setMessage(R.string.dialog_remove_message)
                .setNegativeButton(R.string.action_cancel, null)
                .setPositiveButton(R.string.action_remove_continue,
                        (dialog, which) -> checkRootAndRemove())
                .show();
    }

    private void checkRootAndRemove() {
        checkRootAndRun(true);
    }

    private void checkRootAndRun(boolean remove) {
        if (busy) {
            return;
        }
        busy = true;
        updateButtons();
        appendLog("=== 检查 Breacher 的 root 权限 ===");
        worker.execute(() -> {
            String id = ExploitRunner.runSu("id", 15000);
            boolean hasRoot = id != null && id.contains("uid=0");
            if (!hasRoot) {
                EnvironmentChecker.Status st = EnvironmentChecker.check(this);
                postUi(() -> {
                    env = st;
                    envLoaded = true;
                    applyEnvStatus();
                    busy = false;
                    updateButtons();
                    appendLog("[-] Breacher 尚未获得 root：" + id);
                    showInstallNeedRootDialog(st.ksuLoaded, st.suManagerPackage, remove);
                });
                return;
            }
            appendLog("[+] Breacher 已获得 root。");
            if (remove) {
                appendLog("=== 删除ADB启动通道 ===");
                String out = ExploitRunner.removeChannel(this);
                postUi(() -> {
                    appendLog(out);
                    boolean done = out.contains("DONE");
                    if (done) {
                        suppressAuto = true;
                        autoSwitch.setChecked(false);
                        suppressAuto = false;
                        appendLog("[+] ADB启动通道已删除，开机自动恢复 Root 已关闭（重启后生效）。");
                    } else {
                        appendLog("[-] 删除失败：请确认当前已有 root，且 SU 管理器已授予 Breacher root。");
                    }
                    busy = false;
                    updateButtons();
                    refreshStatus();
                    showSnackbar(done
                            ? R.string.hint_channel_removed : R.string.hint_channel_remove_failed);
                });
                return;
            }
            appendLog("=== 安装ADB启动通道 ===");
            String out = ExploitRunner.installChannel(this);
            postUi(() -> {
                appendLog(out);
                boolean done = out.contains("DONE");
                if (done) {
                    appendLog("[+] 通道安装完成。重启后生效；建议重启一次测试自动恢复。");
                } else {
                    appendLog("[-] 通道安装失败：请确认当前已有 root，且 SU 管理器已授予 Breacher root。");
                }
                busy = false;
                updateButtons();
                refreshStatus();
                showSnackbar(done
                        ? R.string.hint_channel_installed : R.string.hint_channel_failed);
            });
        });
    }

    private void showInstallNeedRootDialog(boolean ksuLoaded, String suPkg, boolean remove) {
        MaterialAlertDialogBuilder builder = new MaterialAlertDialogBuilder(this);
        if (!ksuLoaded) {
            builder.setTitle(R.string.dialog_install_no_root_title)
                    .setMessage(remove
                            ? R.string.dialog_remove_no_root_message
                            : R.string.dialog_install_no_root_message)
                    .setNegativeButton(R.string.action_ok, null)
                    .show();
            return;
        }
        String managerName = EnvironmentChecker.suManagerName(suPkg);
        String display = managerName == null || managerName.isEmpty()
                ? getString(R.string.su_manager_generic) : managerName;
        builder.setTitle(R.string.dialog_install_grant_title)
                .setMessage(getString(R.string.dialog_install_grant_message, display))
                .setNegativeButton(R.string.action_cancel, null);
        if (EnvironmentChecker.hasLaunchIntent(this, suPkg)) {
            builder.setPositiveButton(R.string.action_open_su_manager, (dialog, which) -> {
                if (!EnvironmentChecker.openSuManager(this, suPkg)) {
                    showSnackbar(R.string.hint_su_manager_open_failed);
                }
            });
            builder.setNeutralButton(R.string.action_retry_check,
                    (dialog, which) -> checkRootAndRun(remove));
        } else {
            builder.setPositiveButton(R.string.action_retry_check,
                    (dialog, which) -> checkRootAndRun(remove));
        }
        builder.show();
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
        if (env == null || !envLoaded) {
            showSnackbar(R.string.hint_checking);
            return;
        }
        if (env.ksuLoaded) {
            appendLog("[-] 系统已获取 Root / KernelSU 已加载（" + env.rootReason
                    + "），不能再次执行 exploit。");
            showSnackbar(R.string.hint_root_blocked_loaded);
            return;
        }
        if (env.exploitRunning) {
            appendLog("正在获取 Root，请等待完成。");
            return;
        }
        if (env.parked) {
            appendLog("[-] " + env.parkedReason + "；本次开机不能再次执行 exploit，请重启。");
            showSnackbar(R.string.hint_root_blocked_parked);
            return;
        }
        if (ShizukuHelper.isReady() || isChannelReadyNow()) {
            preflightAndRun();
            return;
        }
        if (ShizukuHelper.isBinderAlive()) {
            pendingShizukuRun = true;
            updateButtons();
            appendLog("请求 Shizuku 权限...");
            if (!ShizukuHelper.requestPermission(REQ_SHIZUKU)) {
                pendingShizukuRun = false;
                updateButtons();
                appendLog("[-] 无法请求 Shizuku 权限");
                guideToShizuku();
            }
            return;
        }
        guideToShizuku();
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
                    env = null;
                    envLoaded = false;
                    rootCheck = null;
                    updateRootUi();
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

    private void clearLog() {
        log.setLength(0);
        logView.setText("");
        AppState.saveLastLog(this, "");
        showSnackbar(R.string.log_cleared);
    }

    private void setAutoSwitchChecked(boolean checked) {
        suppressAuto = true;
        autoSwitch.setChecked(checked);
        suppressAuto = false;
    }

    private void confirmEnableAutoRoot() {
        boolean[] confirmed = {false};
        AlertDialog dialog = new MaterialAlertDialogBuilder(this)
                .setTitle(R.string.dialog_auto_enable_title)
                .setMessage(R.string.dialog_auto_enable_message)
                .setNegativeButton(R.string.action_cancel, null)
                .setPositiveButton(R.string.action_auto_enable_confirm, (d, which) -> {
                    confirmed[0] = true;
                    AppState.setAutoEnabled(this, true);
                    appendLog("开机自动恢复 Root: 开启");
                    refreshStatus();
                })
                .setOnDismissListener(d -> {
                    if (!confirmed[0]) {
                        setAutoSwitchChecked(false);
                    }
                })
                .show();
        tintDialogPositive(dialog);
    }

    private void confirmReboot() {
        AlertDialog dialog = new MaterialAlertDialogBuilder(this)
                .setTitle(R.string.dialog_reboot_title)
                .setMessage(R.string.dialog_reboot_message)
                .setNegativeButton(R.string.action_cancel, null)
                .setPositiveButton(R.string.action_reboot_continue,
                        (d, which) -> confirmRebootFinal())
                .show();
        tintDialogPositive(dialog);
    }

    private void confirmRebootFinal() {
        AlertDialog dialog = new MaterialAlertDialogBuilder(this)
                .setTitle(R.string.dialog_reboot_final_title)
                .setMessage(R.string.dialog_reboot_final_message)
                .setNegativeButton(R.string.action_cancel, null)
                .setPositiveButton(R.string.action_reboot_now,
                        (d, which) -> rebootDevice())
                .show();
        tintDialogPositive(dialog);
    }

    private void tintDialogPositive(AlertDialog dialog) {
        Button positive = dialog.getButton(DialogInterface.BUTTON_POSITIVE);
        if (positive != null) {
            positive.setTextColor(themeColor(com.google.android.material.R.attr.colorError));
        }
    }

    private void rebootDevice() {
        appendLog("=== 硬重启设备 ===");
        worker.execute(() -> {
            ExploitRunner.ShellResult r = ExploitRunner.shell(
                    this, "/system/bin/reboot", 5000);
            if (r.error == null && rebootOutputOk(r.output)) {
                return;
            }
            String shellErr = r.error != null ? r.error : r.output.trim();
            String suOut = ExploitRunner.runSu("/system/bin/reboot", 5000);
            if (suOut != null && !suOut.startsWith("ERR:") && rebootOutputOk(suOut)) {
                return;
            }
            String detail = shellErr + " / su: " + (suOut == null ? "" : suOut.trim());
            postUi(() -> appendLog("[-] 重启失败：" + detail));
        });
    }

    private static boolean rebootOutputOk(String output) {
        if (output == null) {
            return true;
        }
        return !output.contains("Exception")
                && !output.contains("denied")
                && !output.contains("not permitted")
                && !output.contains("Error");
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
            Snackbar bar = Snackbar.make(root, message, Snackbar.LENGTH_SHORT);
            if (bottomNav != null) {
                bar.setAnchorView(bottomNav);
            }
            bar.show();
        }
    }

    @Override
    protected void onSaveInstanceState(Bundle outState) {
        super.onSaveInstanceState(outState);
        outState.putBoolean(STATE_LOG_PAGE, logPageShown);
    }

    @Override
    protected void onDestroy() {
        main.removeCallbacks(runningPoll);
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
