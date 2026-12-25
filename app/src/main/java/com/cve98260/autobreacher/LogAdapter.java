package com.cve98260.autobreacher;

import android.content.Context;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import android.widget.TextView;

import androidx.annotation.NonNull;
import androidx.recyclerview.widget.RecyclerView;

import com.google.android.material.color.MaterialColors;

import java.util.ArrayList;
import java.util.List;

/**
 * Renders structured log items (timestamp, category pill, message) with an
 * optional toggle to hide verbose raw payload output by default.
 */
final class LogAdapter extends RecyclerView.Adapter<LogAdapter.Holder> {
    static final int TONE_NEUTRAL = 0;
    static final int TONE_PRIMARY = 1;
    static final int TONE_SECONDARY = 2;
    static final int TONE_TERTIARY = 3;
    static final int TONE_ERROR = 4;

    private static final int MAX_ENTRIES = 1200;

    interface OnEntryClickListener {
        void onEntryClick(Entry entry);
    }

    static final class Entry {
        final String raw;
        final String time;
        final String tag;
        final String message;
        final int tone;
        final boolean rawPayload;

        Entry(String raw, String time, String tag, String message, int tone, boolean rawPayload) {
            this.raw = raw;
            this.time = time;
            this.tag = tag;
            this.message = message;
            this.tone = tone;
            this.rawPayload = rawPayload;
        }

        static Entry parse(String line) {
            String raw = line == null ? "" : line.trim();
            String time = "";
            String rest = raw;
            if (raw.length() >= 13
                    && raw.charAt(2) == ':'
                    && raw.charAt(5) == ':'
                    && raw.charAt(8) == '.'
                    && raw.charAt(12) == ' ') {
                time = raw.substring(0, 8);
                rest = raw.substring(13).trim();
            }

            String tag = "日志";
            int tone = TONE_NEUTRAL;
            boolean rawPayload = false;

            if (rest.startsWith("[payload]")) {
                tag = "Payload";
                tone = TONE_NEUTRAL;
                rawPayload = true;
                rest = stripPrefix(rest, "[payload]");
            } else if (rest.startsWith("[debug]")) {
                tag = "调试";
                tone = TONE_NEUTRAL;
                rawPayload = true;
                rest = stripPrefix(rest, "[debug]");
            } else if (rest.startsWith("[exploit]")) {
                tag = "进度";
                tone = TONE_PRIMARY;
                rest = stripPrefix(rest, "[exploit]");
            } else if (rest.startsWith("[status]")) {
                tag = "状态";
                tone = TONE_SECONDARY;
                rest = stripPrefix(rest, "[status]");
            } else if (rest.startsWith("[auto]")) {
                tag = "自动";
                tone = TONE_TERTIARY;
                rest = stripPrefix(rest, "[auto]");
            } else if (rest.startsWith("[shizuku]")) {
                tag = "Shizuku";
                tone = TONE_TERTIARY;
                rest = stripPrefix(rest, "[shizuku]");
            } else if (rest.startsWith("[launch]")) {
                tag = "启动";
                tone = TONE_PRIMARY;
                rest = stripPrefix(rest, "[launch]");
            } else if (rest.startsWith("[verify]")) {
                tag = "校验";
                tone = TONE_PRIMARY;
                rest = stripPrefix(rest, "[verify]");
            } else if (rest.startsWith("===") && rest.endsWith("===") && rest.length() > 6) {
                tag = "阶段";
                tone = TONE_PRIMARY;
                rest = rest.substring(3, rest.length() - 3).trim();
            }

            if (!rawPayload) {
                if (rest.startsWith("[+]")) {
                    if ("日志".equals(tag)) {
                        tag = "成功";
                    }
                    tone = TONE_PRIMARY;
                    rest = stripPrefix(rest, "[+]");
                } else if (rest.startsWith("[-]")) {
                    tag = "错误";
                    tone = TONE_ERROR;
                    rest = stripPrefix(rest, "[-]");
                } else if (rest.startsWith("[!]")) {
                    tag = "警告";
                    tone = TONE_ERROR;
                    rest = stripPrefix(rest, "[!]");
                }
            }

            return new Entry(raw, time, tag, rest, tone, rawPayload);
        }

        private static String stripPrefix(String text, String prefix) {
            return text.substring(prefix.length()).trim();
        }
    }

    private final List<Entry> all = new ArrayList<>();
    private final List<Entry> visible = new ArrayList<>();
    private final OnEntryClickListener clickListener;
    private boolean showRawPayload;

    LogAdapter(OnEntryClickListener clickListener) {
        this.clickListener = clickListener;
    }

    void setShowRawPayload(boolean show) {
        if (this.showRawPayload == show) {
            return;
        }
        this.showRawPayload = show;
        rebuildVisible();
    }

    boolean isShowingRawPayload() {
        return showRawPayload;
    }

    void replaceAll(String snapshot) {
        all.clear();
        if (snapshot != null && !snapshot.isEmpty()) {
            for (String line : snapshot.split("\\r?\\n")) {
                if (!line.trim().isEmpty()) {
                    all.add(Entry.parse(line));
                }
            }
            trimAll();
        }
        rebuildVisible();
    }

    boolean appendLine(String line) {
        if (line == null || line.trim().isEmpty()) {
            return false;
        }
        Entry e = Entry.parse(line);
        all.add(e);
        if (all.size() > MAX_ENTRIES) {
            trimAll();
            rebuildVisible();
            return true;
        }
        if (matchesFilter(e)) {
            visible.add(e);
            notifyItemInserted(visible.size() - 1);
            return true;
        }
        return false;
    }

    void clear() {
        all.clear();
        visible.clear();
        notifyDataSetChanged();
    }

    int getTotalCount() {
        return all.size();
    }

    private boolean matchesFilter(Entry e) {
        return showRawPayload || !e.rawPayload;
    }

    private void trimAll() {
        if (all.size() <= MAX_ENTRIES) {
            return;
        }
        int remove = all.size() - (MAX_ENTRIES - 200);
        all.subList(0, remove).clear();
    }

    private void rebuildVisible() {
        visible.clear();
        for (Entry e : all) {
            if (matchesFilter(e)) {
                visible.add(e);
            }
        }
        notifyDataSetChanged();
    }

    @NonNull
    @Override
    public Holder onCreateViewHolder(@NonNull ViewGroup parent, int viewType) {
        View view = LayoutInflater.from(parent.getContext())
                .inflate(R.layout.item_log_entry, parent, false);
        return new Holder(view);
    }

    @Override
    public void onBindViewHolder(@NonNull Holder holder, int position) {
        Entry e = visible.get(position);
        Context ctx = holder.itemView.getContext();

        holder.tag.setText(e.tag);
        holder.time.setText(e.time);
        holder.time.setVisibility(e.time.isEmpty() ? View.GONE : View.VISIBLE);
        holder.message.setText(e.message);
        holder.message.setTypeface(e.rawPayload ? Typeface.MONOSPACE : Typeface.DEFAULT);
        holder.message.setTextSize(e.rawPayload ? 11.5f : 13f);

        int bgAttr;
        int fgAttr;
        switch (e.tone) {
            case TONE_PRIMARY:
                bgAttr = com.google.android.material.R.attr.colorPrimaryContainer;
                fgAttr = com.google.android.material.R.attr.colorOnPrimaryContainer;
                break;
            case TONE_SECONDARY:
                bgAttr = com.google.android.material.R.attr.colorSecondaryContainer;
                fgAttr = com.google.android.material.R.attr.colorOnSecondaryContainer;
                break;
            case TONE_TERTIARY:
                bgAttr = com.google.android.material.R.attr.colorTertiaryContainer;
                fgAttr = com.google.android.material.R.attr.colorOnTertiaryContainer;
                break;
            case TONE_ERROR:
                bgAttr = com.google.android.material.R.attr.colorErrorContainer;
                fgAttr = com.google.android.material.R.attr.colorOnErrorContainer;
                break;
            default:
                bgAttr = com.google.android.material.R.attr.colorSurfaceContainerHighest;
                fgAttr = com.google.android.material.R.attr.colorOnSurfaceVariant;
                break;
        }
        int bgColor = MaterialColors.getColor(ctx, bgAttr, Color.LTGRAY);
        int fgColor = MaterialColors.getColor(ctx, fgAttr, Color.DKGRAY);

        GradientDrawable pill = new GradientDrawable();
        pill.setColor(bgColor);
        pill.setCornerRadius(dp(ctx, 6));
        holder.tag.setBackground(pill);
        holder.tag.setTextColor(fgColor);

        holder.itemView.setOnClickListener(v -> {
            if (clickListener != null) {
                clickListener.onEntryClick(e);
            }
        });
    }

    @Override
    public int getItemCount() {
        return visible.size();
    }

    private static float dp(Context ctx, float value) {
        return value * ctx.getResources().getDisplayMetrics().density;
    }

    static final class Holder extends RecyclerView.ViewHolder {
        final TextView tag;
        final TextView time;
        final TextView message;

        Holder(@NonNull View itemView) {
            super(itemView);
            tag = itemView.findViewById(R.id.logTag);
            time = itemView.findViewById(R.id.logTime);
            message = itemView.findViewById(R.id.logMessage);
        }
    }
}
