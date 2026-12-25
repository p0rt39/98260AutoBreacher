package com.cve98260.autobreacher;

import android.content.Context;
import android.content.res.AssetManager;
import android.os.Build;
import android.util.Log;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileReader;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;

/**
 * Device/version offset profiles loaded from {@code assets/profiles/*.json}.
 *
 * <p>The exploit constants are compiled into {@code libtimer*.so} (the
 * upstream {@code timer.c} includes {@code devices/<id>/offsets.h} at build
 * time). Each JSON profile therefore carries two things:
 * <ul>
 *   <li>the offset data derived from its {@code offsets.h}, for inspection /
 *       validation, and</li>
 *   <li>a matcher (kernel release and/or device, build, fingerprint, Android
 *       release) plus the payload library compiled with those offsets.</li>
 * </ul>
 *
 * <p>{@link #select(Context)} detects the running kernel/ROM and picks the
 * most specific matching profile. A device-codename-only match is rejected:
 * running a payload built for a different kernel build could corrupt kernel
 * memory, so every profile must carry at least one kernel/build/version
 * criterion.
 */
final class DeviceProfiles {
    private static final String TAG = "98260AutoBreacher";
    static final String ASSET_DIR = "profiles";
    private static final int SCHEMA_VERSION = 1;

    /** Identifiers that the upstream timer.c always consumes. */
    private static final String[] REQUIRED_STRING_OFFSETS = {
            "device_name",
            "kernel",
            "ksu_kmi",
            "ksu_package",
    };

    /** Numeric constants, encoded as 0x-prefixed hex strings. */
    private static final String[] REQUIRED_HEX_OFFSETS = {
            "static_timer_site",
            "timer_site_low21",
            "copy_process_low21",
            "task_alloc_bytes",
            "timer_alloc",
            "timer_slab_objs",
            "timer_node_off",
            "fake_cred_off",
            "cred_req",
            "cred_alloc",
            "selinux_state_static",
            "panic_on_warn_static",
            "off_task_cred",
            "cred_uid_off",
            "fullcap",
            "root_user_static",
            "init_user_ns_static",
            "init_ucounts_static",
            "init_groups_static",
            "selinux_blob_off",
            "selinux_sid_kernel",
    };

    private static final Set<String> ALLOWED_MATCH_KEYS = new LinkedHashSet<>(Arrays.asList(
            "devices", "device",
            "models", "model",
            "kernels", "kernel",
            "kernel_regex",
            "android_releases", "android_release",
            "builds", "build",
            "build_regex",
            "fingerprints", "fingerprint",
            "fingerprint_regex"
    ));

    private static final Object LOCK = new Object();
    private static Catalog cachedCatalog;
    private static DeviceSnapshot cachedSnapshot;

    private DeviceProfiles() {
    }

    /** Immutable snapshot of the device properties used for profile matching. */
    static final class DeviceSnapshot {
        final Set<String> devices;          // lower-case codenames
        final Set<String> models;           // lower-case model names
        final Set<String> displays;
        final Set<String> fingerprints;
        final Set<String> androidReleases;
        final String devicePrimary;
        final String modelPrimary;
        final String manufacturer;
        final String displayPrimary;
        final String fingerprintPrimary;
        final String androidReleasePrimary;
        final String androidSdk;
        final String kernel;

        DeviceSnapshot(Set<String> devices, Set<String> models, Set<String> displays,
                       Set<String> fingerprints, Set<String> androidReleases,
                       String devicePrimary, String modelPrimary, String manufacturer,
                       String displayPrimary, String fingerprintPrimary,
                       String androidReleasePrimary, String androidSdk, String kernel) {
            this.devices = Collections.unmodifiableSet(devices);
            this.models = Collections.unmodifiableSet(models);
            this.displays = Collections.unmodifiableSet(displays);
            this.fingerprints = Collections.unmodifiableSet(fingerprints);
            this.androidReleases = Collections.unmodifiableSet(androidReleases);
            this.devicePrimary = devicePrimary;
            this.modelPrimary = modelPrimary;
            this.manufacturer = manufacturer;
            this.displayPrimary = displayPrimary;
            this.fingerprintPrimary = fingerprintPrimary;
            this.androidReleasePrimary = androidReleasePrimary;
            this.androidSdk = androidSdk;
            this.kernel = kernel;
        }

        String deviceLine() {
            String dev = devices.isEmpty() ? "未知" : String.join(",", devices);
            String model = modelPrimary.isEmpty() ? "" : " / " + modelPrimary;
            return dev + model;
        }

        String describe() {
            StringBuilder sb = new StringBuilder();
            sb.append("device=").append(devicePrimary.isEmpty() ? "?" : devicePrimary);
            sb.append(" model=").append(modelPrimary.isEmpty() ? "?" : modelPrimary);
            sb.append(" display=").append(displayPrimary.isEmpty() ? "?" : displayPrimary);
            sb.append(" android=").append(androidReleasePrimary.isEmpty() ? "?" : androidReleasePrimary);
            sb.append(" kernel=").append(kernel.isEmpty() ? "?" : kernel);
            return sb.toString();
        }
    }

    /** One parsed profile file. */
    static final class Profile {
        final String assetName;
        final String id;
        final String name;
        final String status;
        final String notes;
        final String payload;
        final MatchRule match;
        final Map<String, String> offsets;

        Profile(String assetName, String id, String name, String status, String notes,
                String payload, MatchRule match, Map<String, String> offsets) {
            this.assetName = assetName;
            this.id = id;
            this.name = name;
            this.status = status;
            this.notes = notes;
            this.payload = payload;
            this.match = match;
            this.offsets = offsets;
        }

        boolean isVerified() {
            return "verified".equalsIgnoreCase(status);
        }

        MatchResult evaluate(DeviceSnapshot snapshot) {
            return match.evaluate(snapshot);
        }

        String offset(String key) {
            return offsets.get(key);
        }

        long unsignedOffset(String key) throws JSONException {
            return parseUnsignedHex(offsets.get(key), key);
        }
    }

    /** Match criteria. All populated criteria must be satisfied (AND). */
    static final class MatchRule {
        final Set<String> devices = new LinkedHashSet<>();
        final Set<String> models = new LinkedHashSet<>();
        final Set<String> kernels = new LinkedHashSet<>();
        final Set<String> androidReleases = new LinkedHashSet<>();
        final Set<String> builds = new LinkedHashSet<>();
        final Set<String> fingerprints = new LinkedHashSet<>();
        Pattern kernelRegex;
        Pattern buildRegex;
        Pattern fingerprintRegex;

        boolean hasVersionCriterion() {
            return !kernels.isEmpty() || kernelRegex != null
                    || !androidReleases.isEmpty()
                    || !builds.isEmpty() || buildRegex != null
                    || !fingerprints.isEmpty() || fingerprintRegex != null;
        }

        MatchResult evaluate(DeviceSnapshot s) {
            List<String> reasons = new ArrayList<>();
            int score = 0;

            if (!devices.isEmpty()) {
                String hit = intersect(devices, s.devices);
                if (hit == null) {
                    return MatchResult.fail("设备代号不匹配（配置=" + join(devices, ",")
                            + "，当前=" + join(s.devices, ",") + "）");
                }
                reasons.add("device=" + hit);
                score += 100;
            }
            if (!models.isEmpty()) {
                String hit = intersect(models, s.models);
                if (hit == null) {
                    return MatchResult.fail("机型不匹配（配置=" + join(models, ",")
                            + "，当前=" + join(s.models, ",") + "）");
                }
                reasons.add("model=" + hit);
                score += 100;
            }
            if (!kernels.isEmpty()) {
                if (!kernels.contains(s.kernel)) {
                    return MatchResult.fail("内核版本不匹配（配置=" + join(kernels, ",")
                            + "，当前=" + (s.kernel.isEmpty() ? "未知" : s.kernel) + "）");
                }
                reasons.add("kernel=" + s.kernel);
                score += 1000;
            }
            if (kernelRegex != null) {
                String hit = regexHit(kernelRegex, Collections.singleton(s.kernel));
                if (hit == null) {
                    return MatchResult.fail("内核正则不匹配（配置=" + kernelRegex.pattern()
                            + "，当前=" + (s.kernel.isEmpty() ? "未知" : s.kernel) + "）");
                }
                reasons.add("kernel~" + kernelRegex.pattern());
                score += 600;
            }
            if (!androidReleases.isEmpty()) {
                String hit = intersect(androidReleases, s.androidReleases);
                if (hit == null) {
                    return MatchResult.fail("Android 版本不匹配（配置="
                            + join(androidReleases, ",") + "，当前="
                            + join(s.androidReleases, ",") + "）");
                }
                reasons.add("android=" + hit);
                score += 100;
            }
            if (!builds.isEmpty()) {
                String hit = intersect(builds, s.displays);
                if (hit == null) {
                    return MatchResult.fail("系统版本构建号不匹配（配置=" + join(builds, ",")
                            + "，当前=" + join(s.displays, ",") + "）");
                }
                reasons.add("build=" + hit);
                score += 400;
            }
            if (buildRegex != null) {
                String hit = regexHit(buildRegex, s.displays);
                if (hit == null) {
                    return MatchResult.fail("系统版本构建号正则不匹配（配置="
                            + buildRegex.pattern() + "）");
                }
                reasons.add("build~" + buildRegex.pattern());
                score += 250;
            }
            if (!fingerprints.isEmpty()) {
                String hit = intersect(fingerprints, s.fingerprints);
                if (hit == null) {
                    return MatchResult.fail("系统指纹不匹配（配置=" + join(fingerprints, ",")
                            + "）");
                }
                reasons.add("fingerprint=" + hit);
                score += 500;
            }
            if (fingerprintRegex != null) {
                String hit = regexHit(fingerprintRegex, s.fingerprints);
                if (hit == null) {
                    return MatchResult.fail("系统指纹正则不匹配（配置="
                            + fingerprintRegex.pattern() + "）");
                }
                reasons.add("fingerprint~" + fingerprintRegex.pattern());
                score += 300;
            }
            return MatchResult.ok(score, reasons);
        }
    }

    static final class MatchResult {
        final boolean matched;
        final int score;
        final List<String> reasons;
        final String missReason;

        private MatchResult(boolean matched, int score, List<String> reasons, String missReason) {
            this.matched = matched;
            this.score = score;
            this.reasons = Collections.unmodifiableList(reasons);
            this.missReason = missReason;
        }

        static MatchResult ok(int score, List<String> reasons) {
            return new MatchResult(true, score, reasons, null);
        }

        static MatchResult fail(String reason) {
            return new MatchResult(false, 0, Collections.<String>emptyList(), reason);
        }
    }

    static final class Catalog {
        final List<Profile> profiles;
        final List<String> errors;

        Catalog(List<Profile> profiles, List<String> errors) {
            this.profiles = profiles;
            this.errors = errors;
        }
    }

    /** Result of auto-detection + profile selection. */
    static final class Selection {
        final DeviceSnapshot device;
        /** Best matching profile, or null when nothing matched / ambiguous. */
        final Profile profile;
        final MatchResult match;
        final int score;
        final List<String> reasons;
        /** Non-null when no usable profile/payload is available. */
        final String error;
        final List<String> configErrors;

        Selection(DeviceSnapshot device, Profile profile, MatchResult match, int score,
                  List<String> reasons, String error, Catalog catalog) {
            this.device = device;
            this.profile = profile;
            this.match = match;
            this.score = score;
            this.reasons = reasons;
            this.error = error;
            this.configErrors = catalog.errors;
        }

        boolean isReady() {
            return profile != null && error == null;
        }

        boolean hasProfile() {
            return profile != null;
        }

        File payloadFile(Context ctx) {
            return profile == null ? null : DeviceProfiles.payloadFile(ctx, profile.payload);
        }

        /** One-line diagnostic for logs. */
        String summary() {
            if (profile == null) {
                return "未匹配偏移配置：" + error;
            }
            StringBuilder sb = new StringBuilder();
            sb.append("profile=").append(profile.id)
                    .append(" name=").append(profile.name)
                    .append(" status=").append(profile.status)
                    .append(" payload=").append(profile.payload)
                    .append(" score=").append(score);
            if (reasons != null && !reasons.isEmpty()) {
                sb.append(" matched=").append(String.join(",", reasons));
            }
            if (error != null) {
                sb.append(" error=").append(error);
            }
            return sb.toString();
        }

        /** Compact text for the device-info section in the UI. */
        String uiText() {
            if (profile == null) {
                return error == null ? "未匹配" : "未匹配：" + error;
            }
            String statusText = profile.isVerified() ? "已验证" : "未实机验证";
            String text = profile.name + " · " + statusText;
            if (error != null) {
                text += " · " + error;
            }
            return text;
        }
    }

    /** Returns the current device snapshot (cached for the process lifetime). */
    static DeviceSnapshot detect() {
        DeviceSnapshot cached = cachedSnapshot;
        if (cached != null) {
            return cached;
        }
        synchronized (LOCK) {
            if (cachedSnapshot != null) {
                return cachedSnapshot;
            }
            Set<String> devices = new LinkedHashSet<>();
            addLower(devices, Build.DEVICE);
            for (String prop : new String[]{
                    "ro.product.device",
                    "ro.product.vendor.device",
                    "ro.product.odm.device",
                    "ro.product.system.device",
                    "ro.product.product.device",
                    "ro.product.bootimage.device",
                    "ro.build.product",
            }) {
                addLower(devices, AppState.systemProperty(prop));
            }

            Set<String> models = new LinkedHashSet<>();
            addLower(models, Build.MODEL);
            for (String prop : new String[]{
                    "ro.product.model",
                    "ro.product.vendor.model",
                    "ro.product.odm.model",
                    "ro.product.system.model",
            }) {
                addLower(models, AppState.systemProperty(prop));
            }

            Set<String> displays = new LinkedHashSet<>();
            addTrimmed(displays, Build.DISPLAY);
            addTrimmed(displays, AppState.systemProperty("ro.build.display.id"));
            addTrimmed(displays, AppState.systemProperty("ro.build.id"));

            Set<String> fingerprints = new LinkedHashSet<>();
            addTrimmed(fingerprints, Build.FINGERPRINT);
            addTrimmed(fingerprints, AppState.systemProperty("ro.build.fingerprint"));

            Set<String> releases = new LinkedHashSet<>();
            addTrimmed(releases, Build.VERSION.RELEASE);
            addTrimmed(releases, AppState.systemProperty("ro.build.version.release"));
            addTrimmed(releases, AppState.systemProperty("ro.build.version.release_or_codename"));

            String devicePrimary = firstNonEmpty(Build.DEVICE, AppState.systemProperty("ro.product.device"));
            String modelPrimary = firstNonEmpty(Build.MODEL, AppState.systemProperty("ro.product.model"));
            String manufacturer = clean(Build.MANUFACTURER);
            String displayPrimary = firstNonEmpty(Build.DISPLAY, AppState.systemProperty("ro.build.display.id"));
            String fingerprintPrimary = firstNonEmpty(Build.FINGERPRINT, AppState.systemProperty("ro.build.fingerprint"));
            String releasePrimary = firstNonEmpty(Build.VERSION.RELEASE, AppState.systemProperty("ro.build.version.release"));
            String kernel = readKernelRelease();

            cachedSnapshot = new DeviceSnapshot(
                    devices, models, displays, fingerprints, releases,
                    devicePrimary, modelPrimary, manufacturer,
                    displayPrimary, fingerprintPrimary, releasePrimary,
                    String.valueOf(Build.VERSION.SDK_INT), kernel);
            return cachedSnapshot;
        }
    }

    /** Loads profiles (cached) and selects the best match for this device. */
    static Selection select(Context ctx) {
        DeviceSnapshot device = detect();
        Catalog catalog = loadCatalog(ctx);
        Profile best = null;
        MatchResult bestMatch = null;
        List<String> tied = new ArrayList<>();

        for (Profile p : catalog.profiles) {
            MatchResult mr = p.evaluate(device);
            if (!mr.matched) {
                continue;
            }
            if (best == null || mr.score > bestMatch.score) {
                best = p;
                bestMatch = mr;
                tied.clear();
                tied.add(p.id);
            } else if (mr.score == bestMatch.score) {
                tied.add(p.id);
            }
        }

        if (best == null) {
            StringBuilder sb = new StringBuilder();
            sb.append("没有匹配的偏移配置（设备=").append(device.deviceLine())
                    .append("，内核=").append(device.kernel.isEmpty() ? "未知" : device.kernel)
                    .append("）");
            if (!catalog.profiles.isEmpty()) {
                List<String> ids = new ArrayList<>();
                for (Profile p : catalog.profiles) {
                    ids.add(p.id);
                }
                sb.append("；可用配置：").append(String.join("、", ids));
            }
            if (!catalog.errors.isEmpty()) {
                sb.append("；配置错误：").append(String.join("；", catalog.errors));
            }
            return new Selection(device, null, null, 0,
                    Collections.<String>emptyList(), sb.toString(), catalog);
        }

        if (tied.size() > 1) {
            return new Selection(device, null, bestMatch, bestMatch.score,
                    bestMatch.reasons,
                    "多个配置同时匹配且评分相同：" + String.join("、", tied)
                            + "，请检查 assets/" + ASSET_DIR + " 配置",
                    catalog);
        }

        File payload = payloadFile(ctx, best.payload);
        if (!payload.isFile()) {
            return new Selection(device, best, bestMatch, bestMatch.score,
                    bestMatch.reasons,
                    "配置 " + best.id + " 的 payload 不存在：" + best.payload
                            + "（" + payload.getAbsolutePath() + "）",
                    catalog);
        }
        return new Selection(device, best, bestMatch, bestMatch.score,
                bestMatch.reasons, null, catalog);
    }

    static List<Profile> profiles(Context ctx) {
        return loadCatalog(ctx).profiles;
    }

    static List<String> configErrors(Context ctx) {
        return loadCatalog(ctx).errors;
    }

    static File payloadFile(Context ctx, String payloadName) {
        return new File(ctx.getApplicationInfo().nativeLibraryDir, payloadName);
    }

    /** Clears cached profile/catalog data (useful for diagnostics). */
    static void clearCache() {
        synchronized (LOCK) {
            cachedCatalog = null;
            cachedSnapshot = null;
        }
    }

    private static Catalog loadCatalog(Context ctx) {
        Catalog cached = cachedCatalog;
        if (cached != null) {
            return cached;
        }
        synchronized (LOCK) {
            if (cachedCatalog != null) {
                return cachedCatalog;
            }
            cachedCatalog = loadCatalogLocked(ctx.getApplicationContext());
            return cachedCatalog;
        }
    }

    private static Catalog loadCatalogLocked(Context appCtx) {
        List<Profile> profiles = new ArrayList<>();
        List<String> errors = new ArrayList<>();
        Set<String> ids = new LinkedHashSet<>();
        AssetManager am = appCtx.getAssets();
        String[] files = null;
        try {
            files = am.list(ASSET_DIR);
        } catch (IOException e) {
            errors.add("无法列出 assets/" + ASSET_DIR + "：" + e.getMessage());
        }
        if (files == null) {
            files = new String[0];
        }
        Arrays.sort(files);
        for (String file : files) {
            if (!file.endsWith(".json")) {
                continue;
            }
            try {
                String text = readAsset(am, ASSET_DIR + "/" + file);
                Profile p = parseProfile(file, text);
                if (!ids.add(p.id)) {
                    errors.add(file + "：重复的配置 id " + p.id);
                    continue;
                }
                profiles.add(p);
            } catch (JSONException | IOException e) {
                errors.add(file + "：" + e.getMessage());
            } catch (RuntimeException e) {
                errors.add(file + "：" + e);
            }
        }
        if (profiles.isEmpty() && errors.isEmpty()) {
            errors.add("assets/" + ASSET_DIR + " 中没有 .json 配置文件");
        }
        if (!errors.isEmpty()) {
            Log.w(TAG, "device profile load errors: " + errors);
        }
        Log.i(TAG, "loaded " + profiles.size() + " device profile(s)");
        return new Catalog(Collections.unmodifiableList(profiles),
                Collections.unmodifiableList(errors));
    }

    private static Profile parseProfile(String assetName, String text) throws JSONException {
        JSONObject root = new JSONObject(text);
        int schema = root.optInt("schema", -1);
        if (schema != SCHEMA_VERSION) {
            throw new JSONException("不支持的 schema=" + schema
                    + "（当前支持 " + SCHEMA_VERSION + "）");
        }
        String id = requireText(root, "id");
        if (!id.matches("[A-Za-z0-9][A-Za-z0-9._-]*")) {
            throw new JSONException("id 只能包含字母、数字、点、下划线和连字符：" + id);
        }
        String name = optionalText(root, "name", id);
        String status = optionalText(root, "status", "unverified").toLowerCase(Locale.ROOT);
        String notes = optionalText(root, "notes", "");
        String payload = requireText(root, "payload");
        if (!payload.matches("[A-Za-z0-9][A-Za-z0-9._-]*")) {
            throw new JSONException("payload 必须是 nativeLibraryDir 下的文件名，不能包含路径：" + payload);
        }

        JSONObject matchObj = root.optJSONObject("match");
        if (matchObj == null) {
            throw new JSONException("缺少 match 对象");
        }
        MatchRule match = parseMatch(matchObj);
        if (!match.hasVersionCriterion()) {
            throw new JSONException("match 至少需要一项内核/构建/版本条件"
                    + "（kernels、kernel_regex、android_releases、builds、build_regex、"
                    + "fingerprints 或 fingerprint_regex）");
        }

        JSONObject offsetsObj = root.optJSONObject("offsets");
        if (offsetsObj == null) {
            throw new JSONException("缺少 offsets 对象");
        }
        Map<String, String> offsets = parseOffsets(offsetsObj, match);
        return new Profile(assetName, id, name, status, notes, payload, match, offsets);
    }

    private static MatchRule parseMatch(JSONObject obj) throws JSONException {
        Iterator<String> keys = obj.keys();
        while (keys.hasNext()) {
            String key = keys.next();
            if (!ALLOWED_MATCH_KEYS.contains(key)) {
                throw new JSONException("未知的 match 字段：" + key);
            }
        }
        MatchRule rule = new MatchRule();
        readStringSet(obj, rule.devices, true, "devices", "device");
        readStringSet(obj, rule.models, true, "models", "model");
        readStringSet(obj, rule.kernels, false, "kernels", "kernel");
        readStringSet(obj, rule.androidReleases, false, "android_releases", "android_release");
        readStringSet(obj, rule.builds, false, "builds", "build");
        readStringSet(obj, rule.fingerprints, false, "fingerprints", "fingerprint");
        rule.kernelRegex = readPattern(obj, "kernel_regex");
        rule.buildRegex = readPattern(obj, "build_regex");
        rule.fingerprintRegex = readPattern(obj, "fingerprint_regex");
        return rule;
    }

    private static void readStringSet(JSONObject obj, Set<String> target, boolean lowercase,
                                      String... keys) throws JSONException {
        boolean present = false;
        for (String key : keys) {
            if (!obj.has(key) || obj.isNull(key)) {
                continue;
            }
            present = true;
            Object value = obj.get(key);
            List<String> items = new ArrayList<>();
            if (value instanceof String) {
                items.add((String) value);
            } else if (value instanceof JSONArray) {
                JSONArray arr = (JSONArray) value;
                for (int i = 0; i < arr.length(); i++) {
                    Object item = arr.get(i);
                    if (!(item instanceof String)) {
                        throw new JSONException("match." + key + "[" + i + "] 必须是字符串");
                    }
                    items.add((String) item);
                }
            } else {
                throw new JSONException("match." + key + " 必须是字符串或字符串数组");
            }
            for (String item : items) {
                String s = item.trim();
                if (s.isEmpty()) {
                    throw new JSONException("match." + key + " 不能包含空字符串");
                }
                target.add(lowercase ? s.toLowerCase(Locale.ROOT) : s);
            }
        }
        if (present && target.isEmpty()) {
            throw new JSONException("match." + keys[0] + " 不能为空");
        }
    }

    private static Pattern readPattern(JSONObject obj, String key) throws JSONException {
        if (!obj.has(key) || obj.isNull(key)) {
            return null;
        }
        Object value = obj.get(key);
        if (!(value instanceof String)) {
            throw new JSONException("match." + key + " 必须是字符串");
        }
        String pattern = ((String) value).trim();
        if (pattern.isEmpty()) {
            throw new JSONException("match." + key + " 不能为空");
        }
        try {
            return Pattern.compile(pattern);
        } catch (PatternSyntaxException e) {
            throw new JSONException("match." + key + " 正则无效：" + e.getMessage());
        }
    }

    private static Map<String, String> parseOffsets(JSONObject obj, MatchRule match)
            throws JSONException {
        Map<String, String> offsets = new LinkedHashMap<>();
        Iterator<String> keys = obj.keys();
        while (keys.hasNext()) {
            String key = keys.next();
            Object value = obj.get(key);
            if (!(value instanceof String)) {
                throw new JSONException("offsets." + key + " 必须是字符串（十六进制请写成 \"0x...\"）");
            }
            offsets.put(key, ((String) value).trim());
        }
        for (String key : REQUIRED_STRING_OFFSETS) {
            String value = offsets.get(key);
            if (value == null || value.isEmpty()) {
                throw new JSONException("offsets 缺少 " + key);
            }
        }
        for (String key : REQUIRED_HEX_OFFSETS) {
            if (!offsets.containsKey(key)) {
                throw new JSONException("offsets 缺少 " + key);
            }
            parseUnsignedHex(offsets.get(key), key);
        }
        String kernel = offsets.get("kernel");
        if (!match.kernels.isEmpty() && !match.kernels.contains(kernel)) {
            throw new JSONException("offsets.kernel (" + kernel
                    + ") 必须与 match.kernels 中的某一项一致");
        }
        return Collections.unmodifiableMap(offsets);
    }

    private static long parseUnsignedHex(String value, String key) throws JSONException {
        if (value == null) {
            throw new JSONException("offsets 缺少 " + key);
        }
        String s = value.trim();
        if (!s.startsWith("0x") && !s.startsWith("0X")) {
            throw new JSONException("offsets." + key + " 必须是 0x 开头的十六进制字符串："
                    + value);
        }
        try {
            return Long.parseUnsignedLong(s.substring(2), 16);
        } catch (NumberFormatException e) {
            throw new JSONException("offsets." + key + " 不是有效的 64 位无符号十六进制数："
                    + value);
        }
    }

    private static String requireText(JSONObject obj, String key) throws JSONException {
        if (!obj.has(key) || obj.isNull(key)) {
            throw new JSONException("缺少字段 " + key);
        }
        Object value = obj.get(key);
        if (!(value instanceof String)) {
            throw new JSONException("字段 " + key + " 必须是字符串");
        }
        String s = ((String) value).trim();
        if (s.isEmpty()) {
            throw new JSONException("字段 " + key + " 不能为空");
        }
        return s;
    }

    private static String optionalText(JSONObject obj, String key, String fallback)
            throws JSONException {
        if (!obj.has(key) || obj.isNull(key)) {
            return fallback;
        }
        Object value = obj.get(key);
        if (!(value instanceof String)) {
            throw new JSONException("字段 " + key + " 必须是字符串");
        }
        String s = ((String) value).trim();
        return s.isEmpty() ? fallback : s;
    }

    private static String readAsset(AssetManager am, String path) throws IOException {
        try (InputStream in = am.open(path);
             ByteArrayOutputStream out = new ByteArrayOutputStream()) {
            byte[] buf = new byte[4096];
            int n;
            while ((n = in.read(buf)) > 0) {
                out.write(buf, 0, n);
            }
            return new String(out.toByteArray(), StandardCharsets.UTF_8);
        }
    }

    private static String readKernelRelease() {
        String fromProp = normalizeKernel(System.getProperty("os.version", ""));
        if (!fromProp.isEmpty()) {
            return fromProp;
        }
        try (BufferedReader r = new BufferedReader(new FileReader("/proc/version"))) {
            String line = r.readLine();
            if (line != null) {
                String[] parts = line.trim().split("\\s+");
                if (parts.length >= 3) {
                    return clean(parts[2]);
                }
            }
        } catch (Throwable ignored) {
        }
        return "";
    }

    private static String normalizeKernel(String raw) {
        String s = clean(raw);
        if (s.startsWith("Linux version ")) {
            String[] parts = s.split("\\s+");
            if (parts.length >= 3) {
                return clean(parts[2]);
            }
        }
        return s;
    }

    private static String clean(String value) {
        return value == null ? "" : value.replace("\r", "").replace("\n", "").trim();
    }

    private static void addTrimmed(Set<String> target, String value) {
        String s = clean(value);
        if (!s.isEmpty()) {
            target.add(s);
        }
    }

    private static void addLower(Set<String> target, String value) {
        String s = clean(value);
        if (!s.isEmpty()) {
            target.add(s.toLowerCase(Locale.ROOT));
        }
    }

    private static String firstNonEmpty(String primary, String fallback) {
        String a = clean(primary);
        return a.isEmpty() ? clean(fallback) : a;
    }

    private static String intersect(Set<String> required, Set<String> actual) {
        for (String value : required) {
            if (actual.contains(value)) {
                return value;
            }
        }
        return null;
    }

    private static String regexHit(Pattern pattern, Set<String> actual) {
        for (String value : actual) {
            if (pattern.matcher(value).matches()) {
                return value;
            }
        }
        return null;
    }

    private static String join(Set<String> values, String sep) {
        return values.isEmpty() ? "（无）" : String.join(sep, values);
    }
}
