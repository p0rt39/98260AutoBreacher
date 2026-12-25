package com.cve98260.autobreacher;

import java.util.ArrayList;
import java.util.List;

/**
 * Translates raw internal diagnostic messages into short, structured,
 * user-facing labels so the main UI never renders long raw strings, paths,
 * UUIDs, or log dumps.
 */
final class UiFormatter {
    static final int TONE_NEUTRAL = 0;
    static final int TONE_POSITIVE = 1;
    static final int TONE_WARNING = 2;

    static final class ResultSummary {
        final String badge;
        final String text;
        final int tone;

        ResultSummary(String badge, String text, int tone) {
            this.badge = badge;
            this.text = text;
            this.tone = tone;
        }

        boolean isEmpty() {
            return text.isEmpty();
        }
    }

    private UiFormatter() {
    }

    static String formatLogMarker(String raw) {
        if (raw == null || raw.isEmpty()) {
            return "";
        }
        if (raw.contains("KSU_MISSING")) {
            return "KernelSU 未加载";
        }
        if (raw.contains("no successful plant")) {
            return "目标页回收未命中";
        }
        if (raw.contains("fake cred write failed")) {
            return "凭证写入失败";
        }
        if (raw.contains("selinux write failed")) {
            return "SELinux 关闭失败";
        }
        if (raw.contains("base calibration failed")) {
            return "基址校准失败";
        }
        if (raw.contains("cred leak failed")) {
            return "凭证地址泄漏失败";
        }
        if (raw.contains("page event ids not found")) {
            return "内核事件探测失败";
        }
        if (raw.contains("shell exec failed")) {
            return "Shell 执行失败";
        }
        if (raw.contains("parking, do not kill") || raw.contains("-- parking")) {
            return "进程已驻留保护";
        }
        return "";
    }

    static String formatParkedTriggers(EnvironmentChecker.Status st) {
        if (st == null) {
            return "";
        }
        List<String> tags = new ArrayList<>();
        if (st.parkedByTimerProc) {
            tags.add("进程已驻留");
        }
        if (st.parkedByLockFile) {
            tags.add("存在尝试锁");
        }
        if (st.parkedByAutoRecord) {
            tags.add("自动任务已执行");
        } else if (st.parkedByAppRecord) {
            tags.add("单次尝试已占用");
        }
        if (tags.isEmpty() && st.parkedByFlag) {
            tags.add("探测已标记");
        }
        if (tags.isEmpty()) {
            return "本次开机已尝试";
        }
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < tags.size(); i++) {
            if (i > 0) {
                sb.append(" · ");
            }
            sb.append(tags.get(i));
        }
        return sb.toString();
    }

    static ResultSummary formatLastResult(String raw) {
        if (raw == null) {
            return new ResultSummary("", "", TONE_NEUTRAL);
        }
        String s = raw.trim();
        if (s.isEmpty()) {
            return new ResultSummary("", "", TONE_NEUTRAL);
        }
        if (s.startsWith("SUCCESS:")
                || s.contains("KernelSU 已加载")
                || s.contains("KernelSU 已经加载")) {
            return new ResultSummary("成功", "KernelSU 已加载", TONE_POSITIVE);
        }
        if (s.contains("等待用户解锁超时")) {
            return new ResultSummary("已取消", "等待解锁超时，自动恢复已取消", TONE_NEUTRAL);
        }
        if (s.contains("等待超时")) {
            return new ResultSummary("超时", "执行超时，未检测到终态结果", TONE_WARNING);
        }
        if (s.contains("已中断")) {
            return new ResultSummary("已中断", "执行已被中断", TONE_NEUTRAL);
        }
        if (s.contains("exploit 失败并已 park")) {
            String marker = formatLogMarker(s);
            String desc = marker.isEmpty()
                    ? "执行失败并已锁定，请重启设备"
                    : marker + "，已锁定（请重启）";
            return new ResultSummary("已锁定", desc, TONE_WARNING);
        }
        if (s.contains("exploit 失败")) {
            String marker = formatLogMarker(s);
            String desc = marker.isEmpty() ? "执行失败，详情见运行日志" : marker;
            return new ResultSummary("失败", desc, TONE_WARNING);
        }
        if (s.contains("预检拒绝") || s.contains("尝试锁已存在")
                || s.contains("已经执行过 exploit") || s.contains("已经尝试过 exploit")) {
            if (s.contains("已获取 Root") || s.contains("KernelSU 已加载")) {
                return new ResultSummary("已跳过", "系统已获取 Root，无需重复执行", TONE_POSITIVE);
            }
            return new ResultSummary("已锁定", "本次开机已尝试过，请重启后再试", TONE_WARNING);
        }
        if (s.contains("预检失败")) {
            String desc;
            if (s.contains("未授权")) {
                desc = "通道未授权，无法完成预检";
            } else if (s.contains("timeout") || s.contains("超时")) {
                desc = "预检超时，请检查通道连接";
            } else if (s.contains("不可达") || s.contains("refused")) {
                desc = "本机 ADB 通道不可达";
            } else {
                desc = "无法确认系统状态，请重试";
            }
            return new ResultSummary("预检失败", desc, TONE_WARNING);
        }
        if (s.contains("未授权")) {
            return new ResultSummary("未授权", "Shizuku 或 ADB 通道未授权", TONE_WARNING);
        }
        if (s.contains("没有可用的 shell 通道")) {
            return new ResultSummary("未就绪", "请先启动并授权 Shizuku", TONE_WARNING);
        }
        if (s.contains("boot_id")) {
            return new ResultSummary("失败", "无法读取系统启动标识", TONE_WARNING);
        }
        if (s.contains("启动失败")) {
            return new ResultSummary("启动失败", "无法启动 exploit，详情见运行日志", TONE_WARNING);
        }
        if (s.contains("自动 root 异常")) {
            return new ResultSummary("异常", "开机自动恢复异常，详情见运行日志", TONE_WARNING);
        }
        return new ResultSummary("记录", sanitizeShort(s, 36), TONE_NEUTRAL);
    }

    static String formatNotificationText(boolean success, String rawMessage) {
        ResultSummary summary = formatLastResult(rawMessage);
        if (summary.isEmpty()) {
            return success ? "KernelSU 已加载" : "自动恢复失败，请查看日志";
        }
        return summary.badge.isEmpty()
                ? summary.text
                : summary.badge + "：" + summary.text;
    }

    static String formatBootIdShort(String bootId) {
        if (bootId == null || bootId.isEmpty()) {
            return "";
        }
        String t = bootId.trim();
        return t.length() > 8 ? t.substring(0, 8) : t;
    }

    private static String sanitizeShort(String raw, int maxChars) {
        String s = raw.replace('\r', ' ').replace('\n', ' ').trim();
        int paren = s.indexOf('（');
        if (paren > 6) {
            s = s.substring(0, paren).trim();
        }
        if (s.length() > maxChars) {
            return s.substring(0, maxChars - 1) + "…";
        }
        return s;
    }
}
