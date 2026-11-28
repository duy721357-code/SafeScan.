package com.team.safescan.ui.report;

import android.content.Context;
import android.graphics.Typeface;
import android.text.SpannableString;
import android.text.Spanned;
import android.text.style.BackgroundColorSpan;
import android.text.style.ForegroundColorSpan;
import android.text.style.StyleSpan;

import androidx.core.content.ContextCompat;

import com.team.safescan.R;
import com.team.safescan.domain.analysis.RiskAnalyzer;
import com.team.safescan.domain.model.Finding;

import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeParseException;
import java.util.List;
import java.util.Locale;

/**
 * Tiện ích tô sáng ký tự đáng ngờ theo {@link Finding} trên tên miền/URL và định dạng thời gian hiển thị.
 */
public final class DomainHighlightHelper {

    private static final DateTimeFormatter DISPLAY_TIME_FORMAT =
            DateTimeFormatter.ofPattern("dd/MM/yyyy HH:mm", Locale.getDefault())
                    .withZone(ZoneId.systemDefault());

    private DomainHighlightHelper() {
    }

    public static String formatTimestamp(String iso) {
        if (iso == null || iso.trim().isEmpty()) {
            return "";
        }
        try {
            return DISPLAY_TIME_FORMAT.format(Instant.parse(iso.trim()));
        } catch (DateTimeParseException ignored) {
            return iso.trim();
        }
    }

    public static SpannableString highlightFindingsOnHostname(Context context,
                                                              String hostname,
                                                              List<Finding> findings) {
        String safeText = hostname != null ? hostname : "";
        SpannableString spannable = new SpannableString(safeText);
        if (safeText.isEmpty() || findings == null || findings.isEmpty()) {
            return spannable;
        }

        int dangerText = ContextCompat.getColor(context, R.color.report_danger_text);
        int dangerBg = ContextCompat.getColor(context, R.color.report_danger_highlight_bg);
        int warningText = ContextCompat.getColor(context, R.color.report_warning_text);
        int warningBg = ContextCompat.getColor(context, R.color.report_warning_bg);

        for (Finding finding : findings) {
            if (finding == null) {
                continue;
            }
            int start = -1;
            int end = -1;

            int cpOffset = finding.getOffsetCodePoints();
            String suspectChar = finding.getCharacter();
            if (cpOffset >= 0) {
                int totalCodePoints = safeText.codePointCount(0, safeText.length());
                if (cpOffset < totalCodePoints) {
                    int charIdx = safeText.offsetByCodePoints(0, cpOffset);
                    int len = (suspectChar != null && !suspectChar.isEmpty()
                            && safeText.startsWith(suspectChar, charIdx))
                            ? suspectChar.length()
                            : Character.charCount(safeText.codePointAt(charIdx));
                    start = charIdx;
                    end = Math.min(safeText.length(), charIdx + len);
                }
            }

            if ((start < 0 || end <= start) && suspectChar != null && !suspectChar.isEmpty()) {
                int idx = safeText.indexOf(suspectChar);
                if (idx >= 0) {
                    start = idx;
                    end = idx + suspectChar.length();
                }
            }

            if ((start < 0 || end <= start)
                    && finding.getHostLabel() != null
                    && !finding.getHostLabel().isEmpty()) {
                int idx = safeText.indexOf(finding.getHostLabel());
                if (idx >= 0) {
                    start = idx;
                    end = idx + finding.getHostLabel().length();
                }
            }

            if (start >= 0 && end > start && end <= safeText.length()) {
                boolean isHigh = RiskAnalyzer.isHighSeverity(finding.getSeverity());
                applyHighlight(
                        spannable,
                        start,
                        end,
                        isHigh ? dangerText : warningText,
                        isHigh ? dangerBg : warningBg
                );
            }
        }
        return spannable;
    }

    public static SpannableString highlightRange(Context context,
                                                 String text,
                                                 int start,
                                                 int end,
                                                 boolean highRisk) {
        String safeText = text != null ? text : "";
        SpannableString spannable = new SpannableString(safeText);
        if (safeText.isEmpty()) {
            return spannable;
        }
        if (start >= 0 && end > start && end <= safeText.length()) {
            int fg = ContextCompat.getColor(context,
                    highRisk ? R.color.report_danger_text : R.color.report_warning_text);
            int bg = ContextCompat.getColor(context,
                    highRisk ? R.color.report_danger_highlight_bg : R.color.report_warning_bg);
            applyHighlight(spannable, start, end, fg, bg);
        }
        return spannable;
    }

    public static SpannableString highlightCharIndices(Context context,
                                                       String hostText,
                                                       List<Integer> diffIndices) {
        String safeText = hostText != null ? hostText : "";
        SpannableString spannable = new SpannableString(safeText);
        if (safeText.isEmpty() || diffIndices == null || diffIndices.isEmpty()) {
            return spannable;
        }
        int dangerText = ContextCompat.getColor(context, R.color.report_danger_text);
        int dangerBg = ContextCompat.getColor(context, R.color.report_danger_highlight_bg);
        for (Integer idx : diffIndices) {
            if (idx != null && idx >= 0 && idx < safeText.length()) {
                applyHighlight(spannable, idx, idx + 1, dangerText, dangerBg);
            }
        }
        return spannable;
    }

    private static void applyHighlight(SpannableString spannable,
                                       int start,
                                       int end,
                                       int fgColor,
                                       int bgColor) {
        spannable.setSpan(new BackgroundColorSpan(bgColor), start, end,
                Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
        spannable.setSpan(new ForegroundColorSpan(fgColor), start, end,
                Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
        spannable.setSpan(new StyleSpan(Typeface.BOLD), start, end,
                Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
    }
}
