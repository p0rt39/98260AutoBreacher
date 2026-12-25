package com.cve98260.autobreacher;

import android.content.Context;
import android.util.Log;

import java.time.LocalTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;

/**
 * Process-wide log buffer shared by MainActivity and AutoRootService.
 *
 * Every line is timestamped, persisted (debounced) to SharedPreferences and
 * pushed to registered listeners, so the UI sees service logs in real time and
 * keeps the full log across activity restarts.
 */
final class AppLog {
    interface Listener {
        void onLine(String line);
    }

    private static final String TAG = "98260AutoBreacher";
    private static final int MAX_CHARS = 48000;
    private static final int TRIM_TO = 40000;
    private static final long SAVE_DELAY_MS = 200;
    private static final DateTimeFormatter TIME_FMT =
            DateTimeFormatter.ofPattern("HH:mm:ss.SSS");

    private static final Object LOCK = new Object();
    private static final StringBuilder buffer = new StringBuilder();
    private static final List<Listener> listeners = new ArrayList<>();
    private static final ScheduledExecutorService SAVE_EXEC =
            Executors.newSingleThreadScheduledExecutor(r -> {
                Thread t = new Thread(r, "app-log-save");
                t.setDaemon(true);
                return t;
            });

    private static Context app;
    private static boolean loaded;
    private static ScheduledFuture<?> saveFuture;

    private AppLog() {
    }

    static void init(Context ctx) {
        Context appCtx = ctx.getApplicationContext();
        synchronized (LOCK) {
            if (app == null) {
                app = appCtx;
            }
            if (loaded) {
                return;
            }
            loaded = true;
            String old = AppState.lastLog(app);
            buffer.setLength(0);
            buffer.append(old);
            trimLocked();
        }
    }

    /** Registers a listener and returns the current log atomically. */
    static String attach(Context ctx, Listener listener) {
        init(ctx);
        synchronized (LOCK) {
            if (listener != null && !listeners.contains(listener)) {
                listeners.add(listener);
            }
            return buffer.toString();
        }
    }

    static void detach(Listener listener) {
        synchronized (LOCK) {
            listeners.remove(listener);
        }
    }

    static String snapshot(Context ctx) {
        init(ctx);
        synchronized (LOCK) {
            return buffer.toString();
        }
    }

    /** Appends a line (or a block split into lines) with a timestamp. */
    static void add(String tag, String message) {
        if (message == null || message.isEmpty()) {
            return;
        }
        String prefix = LocalTime.now().format(TIME_FMT)
                + (tag == null || tag.isEmpty() ? " " : " [" + tag + "] ");
        List<String> lines = null;
        List<Listener> targets;
        synchronized (LOCK) {
            for (String raw : message.split("\\r?\\n")) {
                if (raw.isEmpty()) {
                    continue;
                }
                String line = prefix + raw;
                buffer.append(line).append('\n');
                if (lines == null) {
                    lines = new ArrayList<>();
                }
                lines.add(line);
            }
            if (lines == null) {
                return;
            }
            trimLocked();
            scheduleSaveLocked();
            targets = listeners.isEmpty() ? null : new ArrayList<>(listeners);
        }
        for (String line : lines) {
            Log.i(TAG, line);
        }
        if (targets != null) {
            for (Listener listener : targets) {
                for (String line : lines) {
                    try {
                        listener.onLine(line);
                    } catch (Throwable ignored) {
                    }
                }
            }
        }
    }

    static void addPayload(String line) {
        add("payload", line);
    }

    static void clear(Context ctx) {
        init(ctx);
        replace("");
    }

    /** Starts a fresh log (new auto-root attempt / new boot). */
    static void reset(Context ctx) {
        init(ctx);
        replace("");
    }

    private static void replace(String text) {
        synchronized (LOCK) {
            buffer.setLength(0);
            buffer.append(text);
        }
        saveNow();
    }

    static void flush(Context ctx) {
        init(ctx);
        saveNow();
    }

    private static void trimLocked() {
        if (buffer.length() <= MAX_CHARS) {
            return;
        }
        int cut = buffer.length() - TRIM_TO;
        int nl = buffer.indexOf("\n", cut);
        if (nl > 0 && nl + 1 < buffer.length()) {
            cut = nl + 1;
        }
        buffer.delete(0, cut);
    }

    private static void scheduleSaveLocked() {
        if (saveFuture == null || saveFuture.isDone()) {
            saveFuture = SAVE_EXEC.schedule(AppLog::saveNow, SAVE_DELAY_MS,
                    TimeUnit.MILLISECONDS);
        }
    }

    private static void saveNow() {
        Context ctx = app;
        if (ctx == null) {
            return;
        }
        String text;
        synchronized (LOCK) {
            text = buffer.toString();
        }
        try {
            AppState.saveLastLog(ctx, text);
        } catch (Throwable ignored) {
        }
    }
}
