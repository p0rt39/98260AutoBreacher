package com.cve98260.autobreacher;

import android.content.ComponentName;
import android.content.Context;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.os.Build;
import android.util.Log;

import java.io.BufferedReader;
import java.io.FileReader;
import java.lang.reflect.Method;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;

final class AppState {
    private static final String TAG = "98260AutoBreacher";
    private static final String PREFS = "state";

    static final String KEY_PRIVATE = "key_private";
    static final String KEY_PUBLIC = "key_public";
    static final String KEY_CHANNEL = "channel_installed";
    static final String KEY_AUTO = "auto_enabled";
    static final String KEY_AUTO_SHIZUKU = "auto_shizuku_enabled";
    static final String KEY_LAST_BOOT = "last_auto_boot";
    static final String KEY_FAKE_BOOT = "fake_attempt_boot";
    static final String KEY_ROOT_BOOT = "root_loaded_boot";
    static final String KEY_LAST_RESULT = "last_auto_result";
    static final String KEY_LAST_LOG = "last_log";

    private AppState() {
    }

    static SharedPreferences prefs(Context ctx) {
        Context de = ctx.createDeviceProtectedStorageContext();
        return de.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
    }

    static KeyPair loadOrCreateKey(Context ctx) throws Exception {
        SharedPreferences p = prefs(ctx);
        String priv = p.getString(KEY_PRIVATE, null);
        String pub = p.getString(KEY_PUBLIC, null);
        if (priv != null && pub != null) {
            try {
                PrivateKey privateKey = AdbKey.decodePrivate(priv);
                PublicKey publicKey = KeyFactory.getInstance("RSA").generatePublic(
                        new X509EncodedKeySpec(Base64.getDecoder().decode(pub)));
                if (publicKey instanceof RSAPublicKey) {
                    return new KeyPair(publicKey, privateKey);
                }
            } catch (Exception e) {
                Log.w(TAG, "stored adb key invalid, generating a new one", e);
            }
        }
        KeyPair kp = AdbKey.generate();
        p.edit()
                .putString(KEY_PRIVATE, AdbKey.encodePrivate(kp.getPrivate()))
                .putString(KEY_PUBLIC, Base64.getEncoder().encodeToString(kp.getPublic().getEncoded()))
                .commit();
        return kp;
    }

    static boolean isChannelInstalled(Context ctx) {
        return prefs(ctx).getBoolean(KEY_CHANNEL, false);
    }

    static void setChannelInstalled(Context ctx, boolean installed) {
        prefs(ctx).edit().putBoolean(KEY_CHANNEL, installed).commit();
    }

    static void clearAdbKey(Context ctx) {
        prefs(ctx).edit().remove(KEY_PRIVATE).remove(KEY_PUBLIC).commit();
    }

    static boolean isAutoEnabled(Context ctx) {
        return prefs(ctx).getBoolean(KEY_AUTO, false);
    }

    static void setAutoEnabled(Context ctx, boolean enabled) {
        prefs(ctx).edit().putBoolean(KEY_AUTO, enabled).commit();
        ComponentName cn = new ComponentName(ctx, BootReceiver.class);
        int state = enabled
                ? PackageManager.COMPONENT_ENABLED_STATE_ENABLED
                : PackageManager.COMPONENT_ENABLED_STATE_DISABLED;
        ctx.getPackageManager().setComponentEnabledSetting(cn, state, PackageManager.DONT_KILL_APP);
    }

    static boolean isAutoStartShizuku(Context ctx) {
        return prefs(ctx).getBoolean(KEY_AUTO_SHIZUKU, false);
    }

    static void setAutoStartShizuku(Context ctx, boolean enabled) {
        prefs(ctx).edit().putBoolean(KEY_AUTO_SHIZUKU, enabled).commit();
    }

    static boolean isFakeAttemptedThisBoot(Context ctx) {
        String boot = bootId();
        return !boot.isEmpty()
                && boot.equals(prefs(ctx).getString(KEY_FAKE_BOOT, ""));
    }

    static void markFakeAttemptedThisBoot(Context ctx) {
        String boot = bootId();
        if (!boot.isEmpty()) {
            prefs(ctx).edit().putString(KEY_FAKE_BOOT, boot).commit();
        }
    }

    static boolean isRootLoadedThisBoot(Context ctx) {
        String boot = bootId();
        return !boot.isEmpty()
                && boot.equals(prefs(ctx).getString(KEY_ROOT_BOOT, ""));
    }

    static void markRootLoadedThisBoot(Context ctx) {
        String boot = bootId();
        if (!boot.isEmpty()) {
            prefs(ctx).edit().putString(KEY_ROOT_BOOT, boot).commit();
        }
    }

    static String bootId() {
        try (BufferedReader r = new BufferedReader(
                new FileReader("/proc/sys/kernel/random/boot_id"))) {
            String line = r.readLine();
            if (line != null) {
                return line.trim();
            }
        } catch (Throwable ignored) {
        }
        return "unknown-" + Build.FINGERPRINT;
    }

    static String systemProperty(String key) {
        try {
            Class<?> cls = Class.forName("android.os.SystemProperties");
            Method get = cls.getMethod("get", String.class);
            Object value = get.invoke(null, key);
            return value == null ? "" : value.toString();
        } catch (Throwable ignored) {
            return "";
        }
    }

    static String lastLog(Context ctx) {
        return prefs(ctx).getString(KEY_LAST_LOG, "");
    }

    static void saveLastLog(Context ctx, String log) {
        if (log.length() > 64000) {
            int cut = log.length() - 48000;
            int nl = log.indexOf('\n', cut);
            log = nl > 0 ? log.substring(nl + 1) : log.substring(cut);
        }
        prefs(ctx).edit().putString(KEY_LAST_LOG, log).apply();
    }

    static void setLastResult(Context ctx, String result) {
        prefs(ctx).edit().putString(KEY_LAST_RESULT, result).apply();
    }

    static String lastResult(Context ctx) {
        return prefs(ctx).getString(KEY_LAST_RESULT, "");
    }
}
