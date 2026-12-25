package com.cve98260.autobreacher;

import android.app.KeyguardManager;
import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.Intent;
import android.content.pm.ServiceInfo;
import android.os.Build;
import android.os.IBinder;
import android.os.UserManager;
import android.util.Log;

import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;

public final class AutoRootService extends Service {
    private static final String TAG = "98260AutoBreacher";
    private static final String CHANNEL_ID = "autoroot";
    private static final int NOTIFICATION_ID = 1001;

    private final AtomicBoolean running = new AtomicBoolean(false);
    private final ExecutorService worker = Executors.newSingleThreadExecutor();

    @Override
    public void onCreate() {
        super.onCreate();
        AppLog.init(this);
        createChannel();
    }

    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        startForegroundCompat("正在等待设备解锁...");
        if (!AppState.isAutoEnabled(this) || !AppState.isChannelInstalled(this)) {
            stopSelf();
            return START_NOT_STICKY;
        }
        if (!running.compareAndSet(false, true)) {
            return START_NOT_STICKY;
        }
        worker.execute(this::runAuto);
        return START_NOT_STICKY;
    }

    private void runAuto() {
        try {
            addLog("开始：等待设备解锁并进入系统");
            if (!waitForUnlock()) {
                finish(false, "等待用户解锁超时，本次开机自动 root 取消。");
                return;
            }
            addLog("设备已解锁");
            try {
                Thread.sleep(2000);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            if (ExploitRunner.isKsuLoaded(this)) {
                String shizuku = ExploitRunner.maybeAutoStartShizuku(this);
                if (!shizuku.isEmpty()) {
                    addLog("[shizuku] " + shizuku);
                }
                finish(true, "KernelSU 已经加载，无需重复运行。");
                return;
            }
            String bootId = AppState.bootId();
            String last = AppState.prefs(this).getString(AppState.KEY_LAST_BOOT, "");
            if (bootId.equals(last)) {
                Log.i(TAG, "auto root already attempted for boot " + bootId);
                AppLog.add("auto", "本次开机已处理过自动 root，跳过");
                stopForegroundCompat();
                stopSelf();
                return;
            }
            AppState.prefs(this).edit()
                    .putString(AppState.KEY_LAST_BOOT, bootId)
                    .apply();
            AppLog.reset(this);
            addLog("boot=" + bootId);
            addLog("设备已解锁，开始自动 root（等待 exploit 完成）...");
            updateNotification("正在运行 CVE-2026-98260 exploit...");

            for (int attempt = 1; attempt <= 3; attempt++) {
                final boolean[] ok = {false};
                final String[] result = {""};
                ExploitRunner.runOnce(this, new ExploitRunner.Listener() {
                    @Override
                    public void onLog(String line) {
                        AppLog.add(null, line);
                    }

                    @Override
                    public void onPayload(String line) {
                        AppLog.addPayload(line);
                    }

                    @Override
                    public void onDone(boolean success, String message) {
                        ok[0] = success;
                        result[0] = message;
                    }
                });
                if (ok[0] || !result[0].startsWith("预检失败") || attempt == 3) {
                    finish(ok[0], result[0]);
                    return;
                }
                addLog("预检未完成，15 秒后重试（" + (attempt + 1) + "/3）：" + result[0]);
                try {
                    Thread.sleep(15000);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    finish(false, result[0]);
                    return;
                }
            }
        } catch (Throwable t) {
            Log.e(TAG, "auto root failed", t);
            finish(false, "自动 root 异常: " + t);
        }
    }

    private boolean waitForUnlock() {
        UserManager um = getSystemService(UserManager.class);
        KeyguardManager km = getSystemService(KeyguardManager.class);
        long deadline = System.currentTimeMillis() + 15L * 60L * 1000L;
        while (System.currentTimeMillis() < deadline) {
            if (isUnlocked(um, km)) {
                return true;
            }
            try {
                Thread.sleep(1000);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return false;
            }
        }
        return isUnlocked(um, km);
    }

    private static boolean isUnlocked(UserManager um, KeyguardManager km) {
        boolean userReady = um == null || um.isUserUnlocked();
        boolean keyguardGone = km == null || !km.isKeyguardLocked();
        return userReady && keyguardGone;
    }

    private void addLog(String line) {
        AppLog.add("auto", line);
    }

    private void finish(boolean success, String message) {
        UiFormatter.ResultSummary summary = UiFormatter.formatLastResult(message);
        String concise = summary.isEmpty() ? message : summary.text;
        addLog((success ? "[+] " : "[-] ") + concise);
        if (message != null && !message.isEmpty() && !message.equals(concise)) {
            AppLog.add("debug", "自动任务原始结果：" + message);
        }
        if (success) {
            AppState.markRootLoadedThisBoot(this);
        }
        AppState.setLastResult(this, message);
        AppLog.flush(this);
        updateNotification(UiFormatter.formatNotificationText(success, message));
        stopForegroundCompat();
        stopSelf();
        running.set(false);
    }

    private void createChannel() {
        NotificationManager nm = getSystemService(NotificationManager.class);
        if (nm != null) {
            NotificationChannel ch = new NotificationChannel(
                    CHANNEL_ID, "98260 AutoBreacher", NotificationManager.IMPORTANCE_LOW);
            ch.setDescription("开机自动恢复临时 Root");
            nm.createNotificationChannel(ch);
        }
    }

    private Notification buildNotification(String text) {
        Intent intent = new Intent(this, MainActivity.class);
        intent.addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP | Intent.FLAG_ACTIVITY_CLEAR_TOP);
        PendingIntent pi = PendingIntent.getActivity(this, 0, intent,
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
        return new Notification.Builder(this, CHANNEL_ID)
                .setSmallIcon(R.drawable.ic_notification_24)
                .setContentTitle("98260 AutoBreacher")
                .setContentText(text)
                .setStyle(new Notification.BigTextStyle().bigText(text))
                .setOngoing(true)
                .setContentIntent(pi)
                .build();
    }

    private void startForegroundCompat(String text) {
        Notification n = buildNotification(text);
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(NOTIFICATION_ID, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE);
        } else {
            startForeground(NOTIFICATION_ID, n);
        }
    }

    private void updateNotification(String text) {
        NotificationManager nm = getSystemService(NotificationManager.class);
        if (nm != null) {
            nm.notify(NOTIFICATION_ID, buildNotification(text));
        }
    }

    private void stopForegroundCompat() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
            stopForeground(STOP_FOREGROUND_REMOVE);
        } else {
            stopForeground(true);
        }
    }

    @Override
    public void onDestroy() {
        worker.shutdownNow();
        AppLog.flush(this);
        super.onDestroy();
    }
}
