package com.team.safescan.ui.education;

import android.os.Bundle;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.fragment.app.Fragment;
import androidx.recyclerview.widget.LinearLayoutManager;
import androidx.recyclerview.widget.RecyclerView;

import com.team.safescan.R;

import java.util.List;

/**
 * Fragment Cẩm nang nhận biết giả mạo (EducationFragment trong 01 & 04_F4_Security_Report.puml).
 * Có thể gắn trực tiếp vào tab của MainActivity hoặc bọc qua {@link EducationHostActivity}.
 */
public class EducationFragment extends Fragment {

    private static final String ARG_RULE_CODE = "arg_rule_code";

    private final SecurityGuideRepository repository = new SecurityGuideRepository();
    private RecyclerView topicList;
    private GuideAdapter adapter;
    private String pendingRuleCode;

    public static EducationFragment newInstance(@Nullable String ruleCode) {
        EducationFragment fragment = new EducationFragment();
        Bundle args = new Bundle();
        if (ruleCode != null) {
            args.putString(ARG_RULE_CODE, ruleCode);
        }
        fragment.setArguments(args);
        return fragment;
    }

    @Nullable
    @Override
    public View onCreateView(@NonNull LayoutInflater inflater,
                             @Nullable ViewGroup container,
                             @Nullable Bundle savedInstanceState) {
        return inflater.inflate(R.layout.fragment_report_education, container, false);
    }

    @Override
    public void onViewCreated(@NonNull View view, @Nullable Bundle savedInstanceState) {
        super.onViewCreated(view, savedInstanceState);

        String initialRule = getArguments() != null ? getArguments().getString(ARG_RULE_CODE) : null;
        if (pendingRuleCode != null) {
            initialRule = pendingRuleCode;
            pendingRuleCode = null;
        }

        List<SecurityGuideRepository.GuideTopic> topics = repository.getAllTopics();
        int initialIndex = repository.findIndexForRuleCode(initialRule);

        topicList = view.findViewById(R.id.report_education_recycler);
        topicList.setLayoutManager(new LinearLayoutManager(requireContext()));
        adapter = new GuideAdapter(topics, initialIndex);
        topicList.setAdapter(adapter);

        if (initialIndex > 0) {
            final int scrollTo = initialIndex;
            topicList.post(new Runnable() {
                @Override
                public void run() {
                    topicList.scrollToPosition(scrollTo);
                }
            });
        }
    }

    public void showTopic(String ruleCode) {
        if (adapter == null || topicList == null) {
            pendingRuleCode = ruleCode;
            return;
        }
        final int index = repository.findIndexForRuleCode(ruleCode);
        if (index >= 0) {
            adapter.focusPosition(index);
            topicList.post(new Runnable() {
                @Override
                public void run() {
                    topicList.scrollToPosition(index);
                }
            });
        }
    }
}
