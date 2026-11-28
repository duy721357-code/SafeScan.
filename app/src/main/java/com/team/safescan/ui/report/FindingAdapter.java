package com.team.safescan.ui.report;

import android.content.Context;
import android.content.res.ColorStateList;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import android.widget.TextView;

import androidx.annotation.NonNull;
import androidx.core.content.ContextCompat;
import androidx.core.view.ViewCompat;
import androidx.recyclerview.widget.RecyclerView;

import com.team.safescan.R;
import com.team.safescan.domain.analysis.RiskAnalyzer;
import com.team.safescan.domain.model.Finding;
import com.team.safescan.ui.AnalysisText;

import java.util.ArrayList;
import java.util.List;

/**
 * Adapter hiển thị danh sách {@link Finding} chi tiết kèm nút mở bài hướng dẫn theo {@code ruleCode}.
 */
public class FindingAdapter extends RecyclerView.Adapter<FindingAdapter.FindingViewHolder> {

    public interface OnRuleGuideClickListener {
        void onOpenGuide(String ruleCode);
    }

    private final List<Finding> items = new ArrayList<>();
    private final OnRuleGuideClickListener listener;

    public FindingAdapter(OnRuleGuideClickListener listener) {
        this.listener = listener;
    }

    public void submitList(List<Finding> newItems) {
        items.clear();
        if (newItems != null) {
            items.addAll(newItems);
        }
        notifyDataSetChanged();
    }

    @NonNull
    @Override
    public FindingViewHolder onCreateViewHolder(@NonNull ViewGroup parent, int viewType) {
        View view = LayoutInflater.from(parent.getContext())
                .inflate(R.layout.item_report_finding, parent, false);
        return new FindingViewHolder(view);
    }

    @Override
    public void onBindViewHolder(@NonNull FindingViewHolder holder, int position) {
        holder.bind(items.get(position), listener);
    }

    @Override
    public int getItemCount() {
        return items.size();
    }

    static class FindingViewHolder extends RecyclerView.ViewHolder {
        private final TextView severityView;
        private final TextView ruleCodeView;
        private final TextView snippetView;
        private final TextView messageView;
        private final TextView metaView;
        private final TextView guideLinkView;

        FindingViewHolder(@NonNull View itemView) {
            super(itemView);
            severityView = itemView.findViewById(R.id.report_item_finding_severity);
            ruleCodeView = itemView.findViewById(R.id.report_item_finding_rule_code);
            snippetView = itemView.findViewById(R.id.report_item_finding_snippet);
            messageView = itemView.findViewById(R.id.report_item_finding_message);
            metaView = itemView.findViewById(R.id.report_item_finding_meta);
            guideLinkView = itemView.findViewById(R.id.report_item_finding_guide_link);
        }

        void bind(final Finding finding, final OnRuleGuideClickListener clickListener) {
            Context context = itemView.getContext();
            bindSeverity(context, finding.getSeverity());

            ruleCodeView.setText(friendlyRuleLabel(finding.getRuleCode()));
            ViewCompat.setBackgroundTintList(
                    ruleCodeView,
                    ColorStateList.valueOf(ContextCompat.getColor(context, R.color.report_surface_subtle))
            );

            String snippet = buildSnippetText(finding);
            if (!snippet.isEmpty()) {
                snippetView.setVisibility(View.VISIBLE);
                snippetView.setText(snippet);
            } else {
                snippetView.setVisibility(View.GONE);
            }

            messageView.setText(AnalysisText.finding(finding));

            String meta = buildTechnicalMeta(finding);
            if (!meta.isEmpty()) {
                metaView.setVisibility(View.VISIBLE);
                metaView.setText(meta);
            } else {
                metaView.setVisibility(View.GONE);
            }

            guideLinkView.setVisibility(clickListener != null ? View.VISIBLE : View.GONE);
            guideLinkView.setOnClickListener(new View.OnClickListener() {
                @Override
                public void onClick(View v) {
                    if (clickListener != null) {
                        clickListener.onOpenGuide(finding.getRuleCode());
                    }
                }
            });
        }

        private void bindSeverity(Context context, String rawSeverity) {
            int bgRes;
            int fgRes;
            String label;

            if (RiskAnalyzer.isHighSeverity(rawSeverity)) {
                bgRes = R.color.report_danger_bg;
                fgRes = R.color.report_danger_text;
                label = "Nghiêm trọng";
            } else if (RiskAnalyzer.isLowSeverity(rawSeverity)) {
                bgRes = R.color.report_info_bg;
                fgRes = R.color.report_info_text;
                label = "Lưu ý nhẹ";
            } else if (RiskAnalyzer.isInfoSeverity(rawSeverity)) {
                bgRes = R.color.report_neutral_bg;
                fgRes = R.color.report_neutral_text;
                label = "Thông tin";
            } else {
                bgRes = R.color.report_warning_bg;
                fgRes = R.color.report_warning_text;
                label = "Cần chú ý";
            }

            severityView.setText(label);
            severityView.setTextColor(ContextCompat.getColor(context, fgRes));
            ViewCompat.setBackgroundTintList(
                    severityView,
                    ColorStateList.valueOf(ContextCompat.getColor(context, bgRes))
            );
        }

        private static String friendlyRuleLabel(String ruleCode) {
            String code = safe(ruleCode);
            switch (code) {
                case "USERINFO_HOST":
                    return "Đánh lừa bằng dấu @";
                case "UNICODE_CONFUSABLE":
                    return "Ký tự Unicode giả mạo";
                case "LOOKALIKE_DIGIT":
                    return "Tráo chữ và số";
                case "LOOKALIKE_TYPO":
                    return "Tên miền gần giống";
                case "MISLEADING_SUBDOMAIN":
                    return "Tên miền phụ gây nhầm";
                default:
                    return "Dấu hiệu bất thường";
            }
        }

        private static String buildSnippetText(Finding f) {
            String ch = safe(f.getCharacter());
            String label = safe(f.getHostLabel());
            if (!ch.isEmpty() && !label.isEmpty() && !ch.equals(label)) {
                return "'" + ch + "' trong " + label;
            }
            if (!ch.isEmpty()) {
                return ch;
            }
            return label;
        }

        private static String buildTechnicalMeta(Finding f) {
            List<String> parts = new ArrayList<>();
            if (f.getOffsetCodePoints() >= 0) {
                parts.add("Vị trí ký tự: " + (f.getOffsetCodePoints() + 1));
            }
            if ("UNICODE_CONFUSABLE".equals(f.getRuleCode()) && !safe(f.getCodePoint()).isEmpty()) {
                parts.add("Mã nhận dạng ký tự: " + f.getCodePoint());
            }
            if (!safe(f.getComparedTo()).isEmpty()) {
                parts.add("Đối chiếu: " + f.getComparedTo());
            }
            if (parts.isEmpty()) {
                return "";
            }
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < parts.size(); i++) {
                if (i > 0) {
                    sb.append(" • ");
                }
                sb.append(parts.get(i));
            }
            return sb.toString();
        }

        private static String safe(String s) {
            return s == null ? "" : s;
        }
    }
}
