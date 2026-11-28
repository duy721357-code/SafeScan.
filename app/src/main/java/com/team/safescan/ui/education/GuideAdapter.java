package com.team.safescan.ui.education;

import android.content.Context;
import android.content.res.ColorStateList;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.TextView;

import androidx.annotation.NonNull;
import androidx.core.content.ContextCompat;
import androidx.core.view.ViewCompat;
import androidx.recyclerview.widget.RecyclerView;

import com.team.safescan.R;
import com.team.safescan.ui.report.DomainHighlightHelper;
import com.google.android.material.card.MaterialCardView;

import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * Adapter hiển thị các thẻ hướng dẫn nhận biết giả mạo có thể mở rộng/thu gọn.
 */
public class GuideAdapter extends RecyclerView.Adapter<GuideAdapter.GuideViewHolder> {

    private final List<SecurityGuideRepository.GuideTopic> topics;
    private final Set<Integer> expandedPositions = new HashSet<>();
    private int highlightedPosition = -1;

    public GuideAdapter(List<SecurityGuideRepository.GuideTopic> topics, int initialExpandedIndex) {
        this.topics = topics;
        if (initialExpandedIndex >= 0 && initialExpandedIndex < topics.size()) {
            expandedPositions.add(initialExpandedIndex);
            highlightedPosition = initialExpandedIndex;
        } else if (!topics.isEmpty()) {
            expandedPositions.add(0);
        }
    }

    public void focusPosition(int index) {
        if (index < 0 || index >= topics.size()) {
            return;
        }
        int prevHighlighted = highlightedPosition;
        highlightedPosition = index;
        expandedPositions.add(index);
        if (prevHighlighted >= 0 && prevHighlighted < topics.size()) {
            notifyItemChanged(prevHighlighted);
        }
        notifyItemChanged(index);
    }

    @NonNull
    @Override
    public GuideViewHolder onCreateViewHolder(@NonNull ViewGroup parent, int viewType) {
        View view = LayoutInflater.from(parent.getContext())
                .inflate(R.layout.item_report_guide, parent, false);
        return new GuideViewHolder(view);
    }

    @Override
    public void onBindViewHolder(@NonNull GuideViewHolder holder, int position) {
        boolean isExpanded = expandedPositions.contains(position);
        boolean isHighlighted = position == highlightedPosition;
        holder.bind(topics.get(position), isExpanded, isHighlighted, new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                int adapterPos = holder.getAdapterPosition();
                if (adapterPos == RecyclerView.NO_POSITION) {
                    return;
                }
                if (expandedPositions.contains(adapterPos)) {
                    expandedPositions.remove(adapterPos);
                } else {
                    expandedPositions.add(adapterPos);
                }
                notifyItemChanged(adapterPos);
            }
        });
    }

    @Override
    public int getItemCount() {
        return topics.size();
    }

    static class GuideViewHolder extends RecyclerView.ViewHolder {
        private final MaterialCardView cardView;
        private final LinearLayout headerLayout;
        private final LinearLayout bodyLayout;
        private final TextView badgeView;
        private final TextView titleView;
        private final TextView summaryView;
        private final ImageView chevronView;
        private final TextView mechanismView;
        private final TextView realExampleView;
        private final TextView fakeExampleView;
        private final TextView spotListView;
        private final TextView protectListView;

        GuideViewHolder(@NonNull View itemView) {
            super(itemView);
            cardView = itemView.findViewById(R.id.report_item_guide_card);
            headerLayout = itemView.findViewById(R.id.report_item_guide_header);
            bodyLayout = itemView.findViewById(R.id.report_item_guide_body);
            badgeView = itemView.findViewById(R.id.report_item_guide_badge);
            titleView = itemView.findViewById(R.id.report_item_guide_title);
            summaryView = itemView.findViewById(R.id.report_item_guide_summary);
            chevronView = itemView.findViewById(R.id.report_item_guide_chevron);
            mechanismView = itemView.findViewById(R.id.report_item_guide_mechanism);
            realExampleView = itemView.findViewById(R.id.report_item_guide_real_example);
            fakeExampleView = itemView.findViewById(R.id.report_item_guide_fake_example);
            spotListView = itemView.findViewById(R.id.report_item_guide_spot_list);
            protectListView = itemView.findViewById(R.id.report_item_guide_protect_list);
        }

        void bind(SecurityGuideRepository.GuideTopic topic,
                  boolean expanded,
                  boolean highlighted,
                  View.OnClickListener toggleListener) {
            Context context = itemView.getContext();

            badgeView.setText(topic.getBadgeLabel());
            ViewCompat.setBackgroundTintList(
                    badgeView,
                    ColorStateList.valueOf(ContextCompat.getColor(context, R.color.report_info_bg))
            );

            titleView.setText(topic.getTitle());
            summaryView.setText(topic.getShortSummary());
            mechanismView.setText(topic.getMechanism());
            realExampleView.setText(topic.getRealExample());
            fakeExampleView.setText(DomainHighlightHelper.highlightRange(
                    context,
                    topic.getFakeExample(),
                    topic.getFakeHighlightStart(),
                    topic.getFakeHighlightEnd(),
                    true
            ));
            spotListView.setText(formatBulletList(topic.getHowToSpot()));
            protectListView.setText(formatBulletList(topic.getHowToProtect()));

            bodyLayout.setVisibility(expanded ? View.VISIBLE : View.GONE);
            chevronView.setRotation(expanded ? 180f : 0f);

            int strokeColor = ContextCompat.getColor(
                    context,
                    highlighted ? R.color.report_accent : R.color.report_stroke
            );
            cardView.setStrokeColor(strokeColor);
            cardView.setStrokeWidth(highlighted ? dpToPx(context, 2) : dpToPx(context, 1));

            headerLayout.setOnClickListener(toggleListener);
        }

        private static String formatBulletList(List<String> lines) {
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < lines.size(); i++) {
                if (i > 0) {
                    sb.append('\n');
                }
                sb.append("• ").append(lines.get(i));
            }
            return sb.toString();
        }

        private static int dpToPx(Context context, int dp) {
            return Math.round(dp * context.getResources().getDisplayMetrics().density);
        }
    }
}
