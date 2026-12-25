package com.cve98260.autobreacher;

import android.Manifest;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.DialogInterface;
import android.content.pm.PackageManager;
import android.content.res.ColorStateList;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.Drawable;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.view.MenuItem;
import android.view.View;
import android.widget.Button;
import android.widget.ImageButton;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.TextView;

import androidx.activity.OnBackPressedCallback;
import androidx.appcompat.app.AlertDialog;
import androidx.appcompat.app.AppCompatActivity;
import androidx.core.widget.NestedScrollView;
import androidx.recyclerview.widget.LinearLayoutManager;
import androidx.recyclerview.widget.RecyclerView;

import com.google.android.material.appbar.MaterialToolbar;
import com.google.android.material.bottomnavigation.BottomNavigationView;
import com.google.android.material.button.MaterialButton;
import com.google.android.material.card.MaterialCardView;
import com.google.android.material.chip.Chip;
import com.google.android.material.chip.ChipGroup;
import com.google.android.material.color.DynamicColors;
import com.google.android.material.color.MaterialColors;
import com.google.android.material.dialog.MaterialAlertDialogBuilder;
import com.google.android.material.divider.MaterialDividerItemDecoration;
import com.google.android.material.materialswitch.MaterialSwitch;
import com.google.android.material.progressindicator.CircularProgressIndicator;
import com.google.android.material.progressindicator.LinearProgressIndicator;
import com.google.android.material.snackbar.Snackbar;

import java.util.Collection;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.regex.Pattern;

import rikka.shizuku.Shizuku;

public final class MainActivity extends AppCompatActivity {
    private static final int REQ_NOTIFICATIONS = 100;
    private static final int REQ_SHIZUKU = 200;

    private final Handler main = new Handler(Looper.getMainLooper());
    private final ExecutorService worker = Executors.newSingleThreadExecutor();
    private boolean started;
    private boolean allowMissingSuOnce;
    private static boolean sessionHeaderLogged;
    private String lastStatusLog;

    private static final String STATE_PAGE = "current_page";
    private static final String STATE_LOG_SHOW_ALL = "log_show_all";

    private static final int PAGE_MAIN = 0;
    private static final int PAGE_PROFILE = 1;
    private static final int PAGE_LOG = 2;

    private static final int BUSY_NONE = 0;
    private static final int BUSY_PREFLIGHT = 1;
    private static final int BUSY_EXPLOIT = 2;
    private static final int BUSY_INSTALL_CHANNEL = 3;
    private static final int BUSY_REMOVE_CHANNEL = 4;

    private MaterialToolbar toolbar;
    private MenuItem refreshItem;
    private NestedScrollView mainScroll;
    private View logPage;
    private View profilePage;
    private NestedScrollView profileScroll;
    private BottomNavigationView bottomNav;
    private MaterialCardView rootIconBadge;
    private ImageView rootIcon;
    private CircularProgressIndicator rootProgress;
    private TextView rootHeadline;
    private TextView rootSupporting;
    private static final int TONE_NEUTRAL = UiFormatter.TONE_NEUTRAL;
    private static final int TONE_POSITIVE = UiFormatter.TONE_POSITIVE;
    private static final int TONE_WARNING = UiFormatter.TONE_WARNING;

    private Chip shizukuStatus;
    private Chip channelStatus;
    private Chip suStatus;
    private MaterialButton rootBtn;
    private MaterialButton rebootBtn;
    private LinearProgressIndicator busyProgress;
    private TextView shizukuManagerValue;
    private View channelAddressRow;
    private View channelPortRow;
    private TextView channelAddressValue;
    private TextView channelPortValue;
    private View suNameRow;
    private TextView suNameValue;
    private MaterialButton installBtn;
    private MaterialButton removeChannelBtn;
    private MaterialButton openShizukuBtn;
    private View autoRootRow;
    private View autoShizukuRow;
    private MaterialSwitch autoSwitch;
    private MaterialSwitch autoShizukuSwitch;
    private TextView deviceValue;
    private TextView deviceCodeValue;
    private View buildRow;
    private TextView buildValue;
    private View kernelRow;
    private TextView kernelValue;
    private Chip profileBadge;
    private TextView profileValue;
    private TextView profileDetail;
    private LinearLayout profileDetailRows;
    private TextView profileConfigErrors;
    private TextView profileOffsetsSection;
    private View profileOffsetsCard;
    private LinearLayout profileOffsetsContainer;
    private LinearLayout profileListContainer;
    private ImageButton copyProfileBtn;
    private DeviceProfiles.Selection profileSelection;
    private String fullBuildText = "";
    private String fullKernelText = "";
    private View rootVerifyBlock;
    private View rootUidRow;
    private View rootSelinuxRow;
    private View rootContextRow;
    private TextView rootUidValue;
    private TextView rootSelinuxValue;
    private TextView rootContextValue;
    private View rootParkedBlock;
    private View parkedTriggerRow;
    private View parkedPidRow;
    private View parkedMarkerRow;
    private TextView parkedTriggerValue;
    private TextView parkedPidValue;
    private TextView parkedMarkerValue;
    private View lastResultRow;
    private Chip lastResultBadge;
    private TextView lastResultValue;
    private TextView lastResultAction;
    private ChipGroup logFilterGroup;
    private RecyclerView logRecycler;
    private TextView logEmptyView;
    private LogAdapter logAdapter;
    private ImageButton copyLogBtn;
    private ImageButton clearLogBtn;
    private View guideHeader;
    private View guideBody;
    private ImageView guideArrow;

    private volatile int busyOp = BUSY_NONE;
    private boolean pendingShizukuRun;
    private boolean suppressAuto;
    private boolean guideExpanded;
    private boolean resumed;
    private boolean envLoaded;
    private EnvironmentChecker.Status env;
    private boolean statusRefreshing;
    private boolean statusRefreshPending;
    private RootCheck rootCheck;
    private int statusSeq;
    private int currentPage = PAGE_MAIN;
    private boolean logShowAll;

    private final Runnable runningPoll = new Runnable() {
        @Override
        public void run() {
            if (resumed && !isFinishing() && !isDestroyed()) {
                refreshStatus();
            }
        }
    };

    private final AppLog.Listener appLogListener = line -> main.post(() -> {
        if (!started || isFinishing() || isDestroyed() || logAdapter == null) {
            return;
        }
        boolean stickBottom = logRecycler != null && !logRecycler.canScrollVertically(1);
        boolean added = logAdapter.appendLine(line);
        updateLogEmptyState();
        if (added && stickBottom && currentPage == PAGE_LOG) {
            scrollLogToBottom();
        }
    });

    private final OnBackPressedCallback pageBackCallback = new OnBackPressedCallback(false) {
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
        AppLog.init(this);
        setContentView(R.layout.activity_main);
        bindViews();
        getOnBackPressedDispatcher().addCallback(this, pageBackCallback);
        int restoredPage = savedInstanceState != null
                ? savedInstanceState.getInt(STATE_PAGE, PAGE_MAIN) : PAGE_MAIN;
        if (restoredPage == PAGE_MAIN && savedInstanceState != null
                && savedInstanceState.getBoolean("log_page", false)) {
            restoredPage = PAGE_LOG;
        }
        logShowAll = savedInstanceState != null
                && savedInstanceState.getBoolean(STATE_LOG_SHOW_ALL, false);
        logAdapter.setShowRawPayload(logShowAll);
        logFilterGroup.check(logShowAll ? R.id.chipLogAll : R.id.chipLogSummary);
        showPage(restoredPage);
        bottomNav.setSelectedItemId(pageNavId(restoredPage));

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
        profileSelection = DeviceProfiles.select(this);
        renderProfilePage();

        if (!sessionHeaderLogged) {
            sessionHeaderLogged = true;
            String profileTag = profileSelection != null && profileSelection.profile != null
                    ? profileSelection.profile.id : "未匹配配置";
            appendLog("98260 AutoBreacher / " + profileTag + "（boot="
                    + UiFormatter.formatBootIdShort(AppState.bootId()) + "）");
            appendLog(info);
            if (profileSelection != null) {
                for (String err : profileSelection.configErrors) {
                    appendLog("[!] 偏移配置错误：" + err);
                }
            }
        }

        renderLastResult();
        updateRootUi();
        updateButtons();
        refreshStatus();
    }

    @Override
    protected void onStart() {
        super.onStart();
        started = true;
        String snapshot = AppLog.attach(this, appLogListener);
        logAdapter.replaceAll(snapshot);
        updateLogEmptyState();
        if (currentPage == PAGE_LOG) {
            scrollLogToBottom();
        }
    }

    @Override
    protected void onStop() {
        started = false;
        AppLog.detach(appLogListener);
        AppLog.flush(this);
        super.onStop();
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
        profilePage = findViewById(R.id.profilePage);
        profileScroll = findViewById(R.id.profileScroll);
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
        channelAddressRow = findViewById(R.id.channelAddressRow);
        channelPortRow = findViewById(R.id.channelPortRow);
        channelAddressValue = findViewById(R.id.channelAddressValue);
        channelPortValue = findViewById(R.id.channelPortValue);
        suNameRow = findViewById(R.id.suNameRow);
        suNameValue = findViewById(R.id.suNameValue);
        installBtn = findViewById(R.id.installBtn);
        removeChannelBtn = findViewById(R.id.removeChannelBtn);
        openShizukuBtn = findViewById(R.id.openShizukuBtn);
        autoRootRow = findViewById(R.id.autoRootRow);
        autoShizukuRow = findViewById(R.id.autoShizukuRow);
        autoSwitch = findViewById(R.id.autoSwitch);
        autoShizukuSwitch = findViewById(R.id.autoShizukuSwitch);
        deviceValue = findViewById(R.id.deviceValue);
        deviceCodeValue = findViewById(R.id.deviceCodeValue);
        buildRow = findViewById(R.id.buildRow);
        buildValue = findViewById(R.id.buildValue);
        kernelRow = findViewById(R.id.kernelRow);
        kernelValue = findViewById(R.id.kernelValue);
        profileBadge = findViewById(R.id.profileBadge);
        profileValue = findViewById(R.id.profileValue);
        profileDetail = findViewById(R.id.profileDetail);
        profileDetailRows = findViewById(R.id.profileDetailRows);
        profileConfigErrors = findViewById(R.id.profileConfigErrors);
        profileOffsetsSection = findViewById(R.id.profileOffsetsSection);
        profileOffsetsCard = findViewById(R.id.profileOffsetsCard);
        profileOffsetsContainer = findViewById(R.id.profileOffsetsContainer);
        profileListContainer = findViewById(R.id.profileListContainer);
        copyProfileBtn = findViewById(R.id.copyProfileBtn);
        rootVerifyBlock = findViewById(R.id.rootVerifyBlock);
        rootUidRow = findViewById(R.id.rootUidRow);
        rootSelinuxRow = findViewById(R.id.rootSelinuxRow);
        rootContextRow = findViewById(R.id.rootContextRow);
        rootUidValue = findViewById(R.id.rootUidValue);
        rootSelinuxValue = findViewById(R.id.rootSelinuxValue);
        rootContextValue = findViewById(R.id.rootContextValue);
        rootParkedBlock = findViewById(R.id.rootParkedBlock);
        parkedTriggerRow = findViewById(R.id.parkedTriggerRow);
        parkedPidRow = findViewById(R.id.parkedPidRow);
        parkedMarkerRow = findViewById(R.id.parkedMarkerRow);
        parkedTriggerValue = findViewById(R.id.parkedTriggerValue);
        parkedPidValue = findViewById(R.id.parkedPidValue);
        parkedMarkerValue = findViewById(R.id.parkedMarkerValue);
        lastResultRow = findViewById(R.id.lastResultRow);
        lastResultBadge = findViewById(R.id.lastResultBadge);
        lastResultValue = findViewById(R.id.lastResultValue);
        lastResultAction = findViewById(R.id.lastResultAction);
        logFilterGroup = findViewById(R.id.logFilterGroup);
        logRecycler = findViewById(R.id.logRecycler);
        logEmptyView = findViewById(R.id.logEmptyView);
        copyLogBtn = findViewById(R.id.copyLogBtn);
        clearLogBtn = findViewById(R.id.clearLogBtn);
        guideHeader = findViewById(R.id.guideHeader);
        guideBody = findViewById(R.id.guideBody);
        guideArrow = findViewById(R.id.guideArrow);

        logAdapter = new LogAdapter(entry -> {
            copyTextToClipboard(getString(R.string.app_name), entry.raw);
            showSnackbar(R.string.log_entry_copied);
        });
        logRecycler.setLayoutManager(new LinearLayoutManager(this));
        logRecycler.setAdapter(logAdapter);
        MaterialDividerItemDecoration divider = new MaterialDividerItemDecoration(
                this, MaterialDividerItemDecoration.VERTICAL);
        divider.setLastItemDecorated(false);
        divider.setDividerInsetStart(dp(14));
        divider.setDividerInsetEnd(dp(14));
        logRecycler.addItemDecoration(divider);

        logFilterGroup.setOnCheckedStateChangeListener((group, checkedIds) -> {
            boolean showAll = checkedIds.contains(R.id.chipLogAll);
            logShowAll = showAll;
            logAdapter.setShowRawPayload(showAll);
            updateLogEmptyState();
            if (currentPage == PAGE_LOG) {
                scrollLogToBottom();
            }
        });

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
                showPage(PAGE_MAIN);
                return true;
            }
            if (id == R.id.nav_profile) {
                showPage(PAGE_PROFILE);
                return true;
            }
            if (id == R.id.nav_log) {
                showPage(PAGE_LOG);
                return true;
            }
            return false;
        });

        rootBtn.setOnClickListener(v -> {
            if (isSuRootLoaded()) {
                openSuManager(env.suManagerPackage);
            } else {
                runRootNow();
            }
        });
        rebootBtn.setOnClickListener(v -> confirmReboot());
        installBtn.setOnClickListener(v -> runInstallChannel());
        removeChannelBtn.setOnClickListener(v -> runRemoveChannel());
        openShizukuBtn.setOnClickListener(v -> openShizukuManager());
        copyLogBtn.setOnClickListener(v -> copyLog());
        clearLogBtn.setOnClickListener(v -> clearLog());
        guideHeader.setOnClickListener(v -> toggleGuide());
        autoRootRow.setOnClickListener(v -> {
            if (autoSwitch.isEnabled()) {
                autoSwitch.toggle();
            }
        });
        autoShizukuRow.setOnClickListener(v -> {
            if (autoShizukuSwitch.isEnabled()) {
                autoShizukuSwitch.toggle();
            }
        });
        buildRow.setOnClickListener(v -> {
            if (!fullBuildText.isEmpty()) {
                copyTextToClipboard(getString(R.string.info_build_label), fullBuildText);
                showSnackbar(getString(R.string.info_value_copied,
                        getString(R.string.info_build_label)));
            }
        });
        kernelRow.setOnClickListener(v -> {
            if (!fullKernelText.isEmpty()) {
                copyTextToClipboard(getString(R.string.info_kernel_label), fullKernelText);
                showSnackbar(getString(R.string.info_value_copied,
                        getString(R.string.info_kernel_label)));
            }
        });
        lastResultRow.setOnClickListener(v -> bottomNav.setSelectedItemId(R.id.nav_log));
        copyProfileBtn.setOnClickListener(v -> copyProfileSummary());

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

    private static int pageNavId(int page) {
        if (page == PAGE_LOG) {
            return R.id.nav_log;
        }
        if (page == PAGE_PROFILE) {
            return R.id.nav_profile;
        }
        return R.id.nav_main;
    }

    private void showPage(int page) {
        currentPage = page;
        boolean showMain = page == PAGE_MAIN;
        boolean showProfile = page == PAGE_PROFILE;
        boolean showLog = page == PAGE_LOG;
        mainScroll.setVisibility(showMain ? View.VISIBLE : View.GONE);
        profilePage.setVisibility(showProfile ? View.VISIBLE : View.GONE);
        logPage.setVisibility(showLog ? View.VISIBLE : View.GONE);
        pageBackCallback.setEnabled(!showMain);
        if (showLog) {
            scrollLogToBottom();
        } else if (showProfile) {
            renderProfilePage();
            if (profileScroll != null) {
                profileScroll.scrollTo(0, 0);
            }
        }
    }

    private void scrollLogToBottom() {
        if (logRecycler == null || logAdapter == null) {
            return;
        }
        int count = logAdapter.getItemCount();
        if (count > 0) {
            logRecycler.post(() -> {
                int last = logAdapter.getItemCount() - 1;
                if (last >= 0) {
                    logRecycler.scrollToPosition(last);
                }
            });
        }
    }

    private void updateLogEmptyState() {
        if (logEmptyView == null || logAdapter == null) {
            return;
        }
        boolean empty = logAdapter.getItemCount() == 0;
        logEmptyView.setVisibility(empty ? View.VISIBLE : View.GONE);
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
        fullBuildText = Build.DISPLAY == null ? "" : Build.DISPLAY.trim();
        buildValue.setText(fullBuildText.isEmpty()
                ? getString(R.string.value_not_available) : fullBuildText);
        fullKernelText = readInfoValue(info, "kernel=");
        kernelValue.setText(fullKernelText.isEmpty()
                ? getString(R.string.value_not_available) : fullKernelText);
    }

    private void copyProfileSummary() {
        if (profileSelection == null) {
            return;
        }
        copyTextToClipboard(getString(R.string.info_profile_label),
                profileSelection.summary());
        showSnackbar(getString(R.string.info_value_copied,
                getString(R.string.info_profile_label)));
    }

    private void addKvRow(String label, String value, boolean mono) {
        if (profileDetailRows == null) {
            return;
        }
        View row = getLayoutInflater().inflate(R.layout.item_profile_kv,
                profileDetailRows, false);
        TextView labelView = row.findViewById(R.id.kvLabel);
        TextView valueView = row.findViewById(R.id.kvValue);
        labelView.setText(label);
        valueView.setText(value);
        if (mono) {
            valueView.setTypeface(Typeface.MONOSPACE);
            valueView.setTextSize(12f);
        }
        profileDetailRows.addView(row);
    }

    private static void appendRuleSet(StringBuilder sb, String label,
                                      Collection<String> values) {
        if (values == null || values.isEmpty()) {
            return;
        }
        if (sb.length() > 0) {
            sb.append("；");
        }
        sb.append(label).append("=").append(String.join(",", values));
    }

    private static void appendRulePattern(StringBuilder sb, String label, Pattern pattern) {
        if (pattern == null) {
            return;
        }
        if (sb.length() > 0) {
            sb.append("；");
        }
        sb.append(label).append("=").append(pattern.pattern());
    }

    private static String describeRule(DeviceProfiles.MatchRule rule) {
        StringBuilder sb = new StringBuilder();
        appendRuleSet(sb, "设备", rule.devices);
        appendRuleSet(sb, "机型", rule.models);
        appendRuleSet(sb, "内核", rule.kernels);
        appendRulePattern(sb, "内核正则", rule.kernelRegex);
        appendRuleSet(sb, "Android", rule.androidReleases);
        appendRuleSet(sb, "构建号", rule.builds);
        appendRulePattern(sb, "构建号正则", rule.buildRegex);
        appendRuleSet(sb, "指纹", rule.fingerprints);
        appendRulePattern(sb, "指纹正则", rule.fingerprintRegex);
        return sb.length() == 0 ? "（无）" : sb.toString();
    }

    private void renderProfilePage() {
        if (profileValue == null || profileBadge == null || profileSelection == null) {
            return;
        }
        DeviceProfiles.Selection sel = profileSelection;
        String badge;
        int tone;
        String value;
        String detail = "";
        if (sel.profile != null && sel.error == null) {
            boolean verified = sel.profile.isVerified();
            badge = getString(verified
                    ? R.string.profile_badge_verified : R.string.profile_badge_unverified);
            tone = verified ? TONE_POSITIVE : TONE_WARNING;
            value = sel.profile.name;
            if (verified) {
                if (sel.reasons != null && !sel.reasons.isEmpty()) {
                    detail = getString(R.string.profile_desc_matched,
                            String.join(" · ", sel.reasons));
                }
            } else {
                detail = getString(R.string.profile_desc_unverified);
            }
        } else if (sel.profile != null) {
            badge = getString(R.string.profile_badge_payload_missing);
            tone = TONE_WARNING;
            value = sel.error == null
                    ? getString(R.string.profile_desc_unmatched) : sel.error;
        } else if (sel.match != null) {
            badge = getString(R.string.profile_badge_conflict);
            tone = TONE_WARNING;
            value = sel.error == null
                    ? getString(R.string.profile_desc_conflict) : sel.error;
            detail = getString(R.string.profile_desc_conflict_hint);
        } else {
            badge = getString(R.string.profile_badge_unmatched);
            tone = TONE_WARNING;
            value = sel.error == null
                    ? getString(R.string.profile_desc_unmatched) : sel.error;
        }
        profileBadge.setVisibility(View.VISIBLE);
        setBadge(profileBadge, badge, tone);
        profileValue.setText(value);
        if (detail.isEmpty()) {
            profileDetail.setVisibility(View.GONE);
        } else {
            profileDetail.setText(detail);
            profileDetail.setVisibility(View.VISIBLE);
        }

        profileDetailRows.removeAllViews();
        if (sel.profile != null) {
            DeviceProfiles.Profile p = sel.profile;
            addKvRow(getString(R.string.profile_label_id), p.id, true);
            addKvRow(getString(R.string.profile_label_payload), p.payload, true);
            addKvRow(getString(R.string.profile_label_status),
                    getString(p.isVerified()
                            ? R.string.profile_badge_verified
                            : R.string.profile_badge_unverified), false);
            if (sel.match != null && sel.match.matched) {
                addKvRow(getString(R.string.profile_label_match),
                        describeRule(p.match), false);
                addKvRow(getString(R.string.profile_label_score),
                        String.valueOf(sel.score), true);
            }
            if (!p.notes.isEmpty()) {
                addKvRow(getString(R.string.profile_label_notes), p.notes, false);
            }
        }
        if (sel.configErrors != null && !sel.configErrors.isEmpty()) {
            profileConfigErrors.setVisibility(View.VISIBLE);
            profileConfigErrors.setText(getString(R.string.profile_config_errors,
                    String.join("\n", sel.configErrors)));
        } else {
            profileConfigErrors.setVisibility(View.GONE);
        }

        DeviceProfiles.Profile selected = sel.profile;
        if (selected == null) {
            profileOffsetsSection.setVisibility(View.GONE);
            profileOffsetsCard.setVisibility(View.GONE);
        } else {
            profileOffsetsSection.setVisibility(View.VISIBLE);
            profileOffsetsCard.setVisibility(View.VISIBLE);
            profileOffsetsContainer.removeAllViews();
            if (selected.offsets.isEmpty()) {
                TextView empty = new TextView(this);
                empty.setText(R.string.profile_offsets_empty);
                empty.setTextColor(themeColor(
                        com.google.android.material.R.attr.colorOnSurfaceVariant));
                profileOffsetsContainer.addView(empty);
            } else {
                for (Map.Entry<String, String> entry : selected.offsets.entrySet()) {
                    View row = getLayoutInflater().inflate(R.layout.item_profile_offset,
                            profileOffsetsContainer, false);
                    ((TextView) row.findViewById(R.id.offsetKey)).setText(entry.getKey());
                    ((TextView) row.findViewById(R.id.offsetValue)).setText(entry.getValue());
                    profileOffsetsContainer.addView(row);
                }
            }
        }

        profileListContainer.removeAllViews();
        List<DeviceProfiles.Profile> all = DeviceProfiles.profiles(this);
        if (all.isEmpty()) {
            TextView empty = new TextView(this);
            empty.setText(R.string.profile_empty);
            empty.setTextColor(themeColor(
                    com.google.android.material.R.attr.colorOnSurfaceVariant));
            int pad = dp(16);
            empty.setPadding(pad, pad, pad, pad);
            profileListContainer.addView(empty);
        } else {
            for (int i = 0; i < all.size(); i++) {
                DeviceProfiles.Profile p = all.get(i);
                View item = getLayoutInflater().inflate(R.layout.item_profile_entry,
                        profileListContainer, false);
                TextView name = item.findViewById(R.id.profileItemName);
                Chip itemBadge = item.findViewById(R.id.profileItemBadge);
                TextView summary = item.findViewById(R.id.profileItemSummary);
                View divider = item.findViewById(R.id.profileItemDivider);
                View body = item.findViewById(R.id.profileItemBody);
                name.setText(p.name);
                setBadge(itemBadge, getString(p.isVerified()
                                ? R.string.profile_badge_verified
                                : R.string.profile_badge_unverified),
                        p.isVerified() ? TONE_POSITIVE : TONE_WARNING);
                DeviceProfiles.MatchResult mr = p.evaluate(sel.device);
                StringBuilder sb = new StringBuilder();
                sb.append("ID: ").append(p.id).append(" · Payload: ").append(p.payload);
                sb.append("\n条件: ").append(describeRule(p.match));
                sb.append("\n当前设备: ");
                if (mr.matched) {
                    sb.append("匹配");
                    if (sel.profile != null && sel.profile.id.equals(p.id)) {
                        sb.append("（当前选用）");
                    }
                    sb.append(" · 评分 ").append(mr.score);
                } else {
                    sb.append("不匹配（").append(mr.missReason).append("）");
                }
                summary.setText(sb.toString());
                final String copied = sb.toString();
                body.setOnClickListener(v -> {
                    copyTextToClipboard(p.name, copied);
                    showSnackbar(getString(R.string.info_value_copied,
                            getString(R.string.info_profile_label)));
                });
                divider.setVisibility(i == all.size() - 1 ? View.GONE : View.VISIBLE);
                profileListContainer.addView(item);
            }
        }
    }

    private void renderLastResult() {
        if (lastResultValue == null) {
            return;
        }
        UiFormatter.ResultSummary summary =
                UiFormatter.formatLastResult(AppState.lastResult(this));
        if (summary.isEmpty()) {
            lastResultBadge.setVisibility(View.GONE);
            lastResultAction.setVisibility(View.GONE);
            lastResultValue.setText(R.string.value_none);
            return;
        }
        if (summary.badge.isEmpty()) {
            lastResultBadge.setVisibility(View.GONE);
        } else {
            lastResultBadge.setVisibility(View.VISIBLE);
            setBadge(lastResultBadge, summary.badge, summary.tone);
        }
        lastResultValue.setText(summary.text);
        lastResultAction.setVisibility(View.VISIBLE);
    }

    private boolean isBusy() {
        return busyOp != BUSY_NONE;
    }

    private boolean isExploitBusy() {
        return busyOp == BUSY_PREFLIGHT || busyOp == BUSY_EXPLOIT;
    }

    private int dp(int value) {
        return Math.round(value * getResources().getDisplayMetrics().density);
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
        boolean canAct = !isBusy();
        boolean exploitRunningNow = isExploitBusy() || (env != null && env.exploitRunning);
        boolean blocked = env != null && env.blocked();
        boolean channelConfigured = (env != null && env.channelConfigured)
                || AppState.isChannelInstalled(this);
        installBtn.setEnabled(canAct);
        if (busyOp == BUSY_INSTALL_CHANNEL) {
            installBtn.setText(R.string.action_installing_channel);
        } else if (channelConfigured) {
            installBtn.setText(R.string.action_reinstall_channel);
        } else {
            installBtn.setText(R.string.action_install_channel);
        }
        boolean showRemove = channelConfigured || busyOp == BUSY_REMOVE_CHANNEL;
        removeChannelBtn.setVisibility(showRemove ? View.VISIBLE : View.GONE);
        removeChannelBtn.setEnabled(canAct && channelConfigured);
        removeChannelBtn.setText(busyOp == BUSY_REMOVE_CHANNEL
                ? R.string.action_removing_channel : R.string.action_remove_channel);

        openShizukuBtn.setEnabled(canAct);
        autoSwitch.setEnabled(canAct);
        autoShizukuSwitch.setEnabled(canAct);
        rebootBtn.setEnabled(ShizukuHelper.isReady()
                || (env != null && (env.ksuLoaded || env.channelReady)));
        boolean suRootLoaded = isSuRootLoaded();
        rootBtn.setEnabled(canAct && !pendingShizukuRun && envLoaded && env != null
                && (suRootLoaded || !blocked));
        if (exploitRunningNow) {
            rootBtn.setText(R.string.action_running);
        } else if (pendingShizukuRun) {
            rootBtn.setText(R.string.action_waiting_shizuku);
        } else if (!envLoaded || env == null) {
            rootBtn.setText(R.string.action_checking);
        } else if (suRootLoaded) {
            rootBtn.setText(R.string.action_open_su_manager);
        } else if (blocked) {
            rootBtn.setText(env.ksuLoaded
                    ? R.string.action_root_disabled_loaded
                    : R.string.action_root_disabled_parked);
        } else {
            rootBtn.setText(R.string.action_get_root);
        }
        busyProgress.setVisibility(isBusy() ? View.VISIBLE : View.GONE);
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
        boolean showParkedDetails = false;
        if (envLoaded && env != null && env.ksuLoaded) {
            boolean suOnly = env.rootSource == EnvironmentChecker.Status.ROOT_SU;
            rootHeadline.setText(suOnly
                    ? R.string.root_state_loaded_su : R.string.root_state_loaded);
            if (env.rootSource == EnvironmentChecker.Status.ROOT_SU) {
                supporting = getString(R.string.root_desc_loaded_su);
            } else if (env.rootSource == EnvironmentChecker.Status.ROOT_RECORD) {
                supporting = getString(R.string.root_desc_loaded_record);
            } else {
                supporting = getString(R.string.root_desc_loaded_ksu);
            }
            rootIcon.setImageResource(R.drawable.ic_verified_24);
            rootIcon.setVisibility(View.VISIBLE);
            rootProgress.setVisibility(View.GONE);
            badgeColor = themeColor(com.google.android.material.R.attr.colorPrimaryContainer);
            iconTint = themeColor(com.google.android.material.R.attr.colorOnPrimaryContainer);
            showVerify = true;
        } else if (isExploitBusy() || (env != null && env.exploitRunning)) {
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
            supporting = getString(env.parkedByTimerProc
                    ? R.string.root_desc_blocked_parked_proc
                    : R.string.root_desc_blocked_parked_simple);
            rootIcon.setImageResource(R.drawable.ic_lock_24);
            rootIcon.setVisibility(View.VISIBLE);
            rootProgress.setVisibility(View.GONE);
            badgeColor = themeColor(com.google.android.material.R.attr.colorErrorContainer);
            iconTint = themeColor(com.google.android.material.R.attr.colorOnErrorContainer);
            supportingColor = themeColor(com.google.android.material.R.attr.colorError);
            showParkedDetails = true;
        } else {
            rootHeadline.setText(R.string.root_state_not_loaded);
            if (env.transportReady()) {
                if (!env.suManagerInstalled) {
                    supporting = getString(R.string.root_desc_ready_no_su);
                } else if (env.shizukuReady) {
                    supporting = getString(R.string.root_desc_ready_shizuku);
                } else {
                    supporting = getString(R.string.root_desc_ready_adb);
                }
            } else if (env.shizukuAlive && !env.shizukuGranted) {
                supporting = getString(R.string.root_desc_shizuku_unauth);
            } else if (env.channelConfigured && !env.channelReady) {
                supporting = getString(R.string.root_desc_channel_pending);
            } else {
                supporting = getString(R.string.root_desc_no_transport);
            }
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

        if (showParkedDetails && env != null) {
            String triggers = UiFormatter.formatParkedTriggers(env);
            String pid = env.parkedTimerPid == null ? "" : env.parkedTimerPid.trim();
            String marker = UiFormatter.formatLogMarker(env.parkedLogMarker);
            boolean hasAny = !triggers.isEmpty() || !pid.isEmpty() || !marker.isEmpty();
            rootParkedBlock.setVisibility(hasAny ? View.VISIBLE : View.GONE);
            if (hasAny) {
                bindVerifyRow(parkedTriggerRow, parkedTriggerValue, triggers);
                bindVerifyRow(parkedPidRow, parkedPidValue, pid);
                bindVerifyRow(parkedMarkerRow, parkedMarkerValue, marker);
            }
        } else {
            rootParkedBlock.setVisibility(View.GONE);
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
        String portTrimmed = portProp == null ? "" : portProp.trim();
        boolean hasPort = !portTrimmed.isEmpty();
        channelAddressRow.setVisibility(env.channelConfigured ? View.VISIBLE : View.GONE);
        channelPortRow.setVisibility(
                (env.channelConfigured || hasPort) ? View.VISIBLE : View.GONE);
        if (env.channelConfigured) {
            channelAddressValue.setText(getString(R.string.channel_address_format,
                    AdbLocal.DEFAULT_PORT));
        }
        if (env.channelConfigured || hasPort) {
            channelPortValue.setText(hasPort ? portTrimmed : getString(R.string.port_not_set));
        }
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
        renderLastResult();
        if (isBusy()) {
            updateButtons();
            updateRootUi();
            return;
        }
        if (statusRefreshing) {
            statusRefreshPending = true;
            return;
        }
        updateButtons();

        statusRefreshing = true;
        final int seq = ++statusSeq;
        worker.execute(() -> {
            EnvironmentChecker.Status st;
            RootCheck check = null;
            try {
                st = EnvironmentChecker.check(this);
                if (st.ksuLoaded && (st.shizukuReady || st.channelReady)) {
                    String v = ExploitRunner.verifyRoot(this);
                    if (v != null && !v.isEmpty() && !v.startsWith("ERR:")) {
                        RootCheck parsed = parseRootVerify(v);
                        if (parsed.hasAny()) {
                            check = parsed;
                        }
                    }
                }
            } catch (Throwable t) {
                final String err = String.valueOf(t);
                postUi(() -> {
                    statusRefreshing = false;
                    appendLog("[!] 状态刷新异常：" + err);
                    if (statusRefreshPending) {
                        statusRefreshPending = false;
                        refreshStatus();
                    }
                });
                return;
            }
            final EnvironmentChecker.Status finalStatus = st;
            final RootCheck finalCheck = check;
            postUi(() -> {
                statusRefreshing = false;
                if (seq == statusSeq) {
                    env = finalStatus;
                    envLoaded = true;
                    rootCheck = finalCheck;
                    applyEnvStatus();
                    updateButtons();
                    logStatusIfChanged(finalStatus, finalCheck);
                    if (finalStatus.exploitRunning && !isBusy() && resumed) {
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

    private void logStatusIfChanged(EnvironmentChecker.Status st, RootCheck check) {
        StringBuilder sig = new StringBuilder();
        sig.append(st.bootId).append('|')
                .append(st.ksuLoaded).append('|').append(st.rootReason)
                .append('|').append(st.parked).append('|').append(st.parkedReason)
                .append('|').append(st.exploitRunning)
                .append('|').append(st.shizukuAlive).append('|').append(st.shizukuGranted)
                .append('|').append(st.channelConfigured).append('|').append(st.channelState)
                .append('|').append(st.channelReady)
                .append('|').append(st.suManagerSummary)
                .append('|').append(st.probeOk).append('|').append(st.probeDetail);
        if (check != null) {
            sig.append('|').append(check.uid).append(check.selinux).append(check.context);
        }
        String signature = sig.toString();
        if (signature.equals(lastStatusLog)) {
            return;
        }
        lastStatusLog = signature;
        String stateText;
        if (st.ksuLoaded) {
            stateText = "已加载 Root";
        } else if (st.parked) {
            stateText = "已锁定（需重启）";
        } else if (st.exploitRunning) {
            stateText = "正在获取 Root";
        } else {
            stateText = "未加载 Root";
        }
        String shizuku = !st.shizukuAlive ? "未运行"
                : (st.shizukuGranted ? "已授权" : "未授权");
        String channel;
        switch (st.channelState) {
            case EnvironmentChecker.Status.CHANNEL_READY:
                channel = "可用";
                break;
            case EnvironmentChecker.Status.CHANNEL_KEY_UNAUTHORIZED:
                channel = "密钥未授权";
                break;
            case EnvironmentChecker.Status.CHANNEL_UNREACHABLE:
                channel = "不可达";
                break;
            default:
                channel = "未安装";
                break;
        }
        String su = st.suManagerSummary.isEmpty() ? "未安装" : st.suManagerSummary;
        AppLog.add("status", stateText + " · Shizuku " + shizuku
                + " · ADB通道 " + channel + " · SU " + su);
        if (st.ksuLoaded && !st.rootReason.isEmpty()) {
            AppLog.add("debug", "Root 检测详情：" + st.rootReason);
        }
        if (st.parked) {
            StringBuilder summary = new StringBuilder("锁定依据：")
                    .append(UiFormatter.formatParkedTriggers(st));
            if (st.parkedTimerPid != null && !st.parkedTimerPid.isEmpty()) {
                summary.append(" · PID ").append(st.parkedTimerPid);
            }
            String marker = UiFormatter.formatLogMarker(st.parkedLogMarker);
            if (!marker.isEmpty()) {
                summary.append(" · ").append(marker);
            }
            AppLog.add("status", summary.toString());
            if (!st.parkedReason.isEmpty()) {
                AppLog.add("debug", "锁定原始依据：" + st.parkedReason);
            }
        }
        if (check != null && check.hasAny()) {
            StringBuilder v = new StringBuilder("Root 校验：UID=").append(check.uid);
            if (!check.selinux.isEmpty()) {
                v.append(" · SELinux=").append(check.selinux);
            }
            if (!check.context.isEmpty()) {
                v.append(" · ").append(check.context);
            }
            AppLog.add("status", v.toString());
        }
        if (!st.probeOk && !st.probeDetail.isEmpty()) {
            AppLog.add("status", "探测提示：" + st.probeDetail);
        }
    }

    private boolean isSuRootLoaded() {
        return envLoaded && env != null && env.ksuLoaded
                && env.rootSource == EnvironmentChecker.Status.ROOT_SU;
    }

    private void openSuManager(String suPkg) {
        String pkg = suPkg == null || suPkg.isEmpty()
                ? (env != null ? env.suManagerPackage : "") : suPkg;
        if (EnvironmentChecker.openSuManager(this, pkg)) {
            String name = pkg == null || pkg.isEmpty()
                    ? null : EnvironmentChecker.suManagerName(pkg);
            appendLog("已打开 SU 管理器"
                    + (name == null || name.isEmpty() ? "" : "（" + name + "）") + "。");
            showSnackbar(R.string.hint_su_manager_opened);
        } else {
            appendLog("[-] 未找到可用的 SU 管理器。");
            showSnackbar(R.string.hint_su_manager_open_failed);
        }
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
                    allowMissingSuOnce = true;
                    startExploitNow();
                })
                .show();
    }

    private void showRequiredSuMissingDialog(String managerName, String pkg,
                                             String installedSummary) {
        String installed = installedSummary == null || installedSummary.isEmpty()
                ? getString(R.string.state_not_installed) : installedSummary;
        String message;
        if (pkg == null || pkg.isEmpty()) {
            message = getString(R.string.dialog_su_required_message_generic,
                    managerName, installed);
        } else {
            message = getString(R.string.dialog_su_required_message,
                    managerName, pkg, installed);
        }
        new MaterialAlertDialogBuilder(this)
                .setTitle(R.string.dialog_su_required_title)
                .setMessage(message)
                .setNegativeButton(R.string.action_cancel, null)
                .setPositiveButton(R.string.action_continue_anyway, (dialog, which) -> {
                    appendLog("[!] 用户选择在缺少可用 KernelSU 系 SU 管理器（" + managerName
                            + (pkg == null || pkg.isEmpty() ? "" : " / " + pkg)
                            + "）的情况下继续。");
                    allowMissingSuOnce = true;
                    startExploitNow();
                })
                .show();
    }

    private void preflightAndRun() {
        if (isBusy()) {
            return;
        }
        busyOp = BUSY_PREFLIGHT;
        updateButtons();
        appendLog("=== 执行前环境复检 ===");
        worker.execute(() -> {
            EnvironmentChecker.Status st = EnvironmentChecker.check(this);
            postUi(() -> {
                env = st;
                envLoaded = true;
                applyEnvStatus();
                if (st.ksuLoaded) {
                    appendLog("[-] 复检终止：系统已获取 Root，不能再次执行。");
                    if (!st.rootReason.isEmpty()) {
                        AppLog.add("debug", "Root 检测详情：" + st.rootReason);
                    }
                    busyOp = BUSY_NONE;
                    updateButtons();
                    return;
                }
                if (st.exploitRunning) {
                    appendLog("复检终止：已有 exploit 正在执行，请等待完成。");
                    busyOp = BUSY_NONE;
                    updateButtons();
                    return;
                }
                if (st.parked) {
                    appendLog("[-] 复检终止：本次开机已锁定（"
                            + UiFormatter.formatParkedTriggers(st) + "），请重启设备后再试。");
                    if (!st.parkedReason.isEmpty()) {
                        AppLog.add("debug", "锁定原始依据：" + st.parkedReason);
                    }
                    busyOp = BUSY_NONE;
                    updateButtons();
                    return;
                }
                if (!st.transportReady()) {
                    appendLog("[-] 复检终止：Shizuku 未运行或未授权。");
                    busyOp = BUSY_NONE;
                    updateButtons();
                    guideToShizuku();
                    return;
                }
                if (!st.probeOk) {
                    appendLog("[-] 复检终止：无法完成系统状态探测"
                            + (st.probeDetail.isEmpty() ? "" : "（" + st.probeDetail + "）"));
                    busyOp = BUSY_NONE;
                    updateButtons();
                    return;
                }
                if (st.profileMatched && !st.lateLoadSuAvailable) {
                    String requiredDesc = st.requiredSuPackage.isEmpty()
                            ? "" : "（配置默认 " + st.requiredSuManagerName + " / "
                            + st.requiredSuPackage + "）";
                    appendLog("[!] 当前偏移配置 " + st.profileId
                            + " 的 payload 需要通过 ksud late-load 加载，但未检测到可用的 KernelSU 系 SU 管理器"
                            + requiredDesc + "；当前已检测到：" + st.suManagerSummary + "。");
                    busyOp = BUSY_NONE;
                    updateButtons();
                    showRequiredSuMissingDialog(
                            st.requiredSuPackage.isEmpty()
                                    ? "KernelSU 系 SU 管理器" : st.requiredSuManagerName,
                            st.requiredSuPackage, st.suManagerSummary);
                    return;
                }
                if (!st.suManagerInstalled) {
                    appendLog("[!] 未检测到 KernelSU / BakaSU 等 SU 管理器。");
                    busyOp = BUSY_NONE;
                    updateButtons();
                    showSuManagerMissingDialog();
                    return;
                }
                if (st.profileMatched && !st.requiredSuPackage.isEmpty()
                        && !st.requiredSuPackage.equals(st.selectedSuPackage)) {
                    appendLog("[+] 将使用已安装的 SU 管理器 " + st.selectedSuManagerName
                            + "（" + st.selectedSuPackage + "）替代配置默认 "
                            + st.requiredSuPackage + "。");
                }
                appendLog("[+] 环境复检通过：未获取 Root、本次开机未尝试 exploit、通道可用、SU 管理器："
                        + st.suManagerSummary);
                busyOp = BUSY_NONE;
                startExploitNow();
            });
        });
    }

    private void runInstallChannel() {
        if (isBusy()) {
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
        if (isBusy()) {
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
        if (isBusy()) {
            return;
        }
        busyOp = remove ? BUSY_REMOVE_CHANNEL : BUSY_INSTALL_CHANNEL;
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
                    busyOp = BUSY_NONE;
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
                    busyOp = BUSY_NONE;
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
                busyOp = BUSY_NONE;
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
        if (isBusy() || pendingShizukuRun) {
            return;
        }
        if (env == null || !envLoaded) {
            showSnackbar(R.string.hint_checking);
            return;
        }
        if (env.ksuLoaded) {
            appendLog("[-] 系统已获取 Root，重启前不能再次执行。");
            showSnackbar(R.string.hint_root_blocked_loaded);
            return;
        }
        if (env.exploitRunning) {
            appendLog("正在获取 Root，请等待完成。");
            return;
        }
        if (env.parked) {
            appendLog("[-] 本次开机已锁定（"
                    + UiFormatter.formatParkedTriggers(env) + "），请重启后再试。");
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
        if (isBusy()) {
            return;
        }
        busyOp = BUSY_EXPLOIT;
        updateButtons();
        appendLog("=== 立即获取 Root ===");
        final boolean allowMissingSu = allowMissingSuOnce;
        allowMissingSuOnce = false;
        worker.execute(() -> ExploitRunner.runOnce(this, allowMissingSu, new ExploitRunner.Listener() {
            @Override
            public void onLog(String line) {
                appendLog(line);
            }

            @Override
            public void onPayload(String line) {
                AppLog.addPayload(line);
            }

            @Override
            public void onDone(boolean success, String message) {
                postUi(() -> {
                    UiFormatter.ResultSummary summary = UiFormatter.formatLastResult(message);
                    String concise = summary.isEmpty() ? message : summary.text;
                    appendLog((success ? "[+] " : "[-] ") + concise);
                    if (message != null && !message.isEmpty() && !message.equals(concise)) {
                        AppLog.add("debug", "原始结果：" + message);
                    }
                    AppState.setLastResult(MainActivity.this, message);
                    AppLog.flush(MainActivity.this);
                    busyOp = BUSY_NONE;
                    env = null;
                    envLoaded = false;
                    rootCheck = null;
                    renderLastResult();
                    updateRootUi();
                    updateButtons();
                    refreshStatus();
                });
            }
        }));
    }

    private void copyTextToClipboard(String label, String text) {
        ClipboardManager clipboard =
                (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
        if (clipboard != null) {
            clipboard.setPrimaryClip(ClipData.newPlainText(label, text));
        }
    }

    private void copyLog() {
        copyTextToClipboard(getString(R.string.app_name), AppLog.snapshot(this));
        showSnackbar(R.string.log_copied);
    }

    private void clearLog() {
        AppLog.clear(this);
        if (logAdapter != null) {
            logAdapter.clear();
        }
        updateLogEmptyState();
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
        if (text == null || text.isEmpty()) {
            return;
        }
        AppLog.add(null, text);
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
        outState.putInt(STATE_PAGE, currentPage);
        outState.putBoolean(STATE_LOG_SHOW_ALL, logShowAll);
    }

    @Override
    protected void onDestroy() {
        main.removeCallbacks(runningPoll);
        AppLog.detach(appLogListener);
        AppLog.flush(this);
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
