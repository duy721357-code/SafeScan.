package com.team.safescan.ui.report;

import android.content.Context;
import android.content.Intent;
import android.os.Bundle;
import android.view.View;
import android.widget.LinearLayout;
import android.widget.TextView;

import androidx.activity.EdgeToEdge;
import androidx.appcompat.app.AppCompatActivity;
import androidx.core.content.ContextCompat;
import androidx.core.graphics.Insets;
import androidx.core.view.ViewCompat;
import androidx.core.view.WindowInsetsCompat;

import com.google.android.material.appbar.MaterialToolbar;
import com.google.android.material.button.MaterialButton;
import com.google.android.material.card.MaterialCardView;
import com.google.android.material.textfield.TextInputEditText;
import com.team.safescan.R;
import com.team.safescan.domain.analysis.OfflineAnalyzer;
import com.team.safescan.domain.model.InputSource;
import com.team.safescan.domain.model.OfflineAnalysisResult;
import com.team.safescan.domain.model.OfflineStatus;
import com.team.safescan.domain.model.ScanRequest;
import com.team.safescan.util.TimeProvider;

import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

/**
 * Màn hình So sánh hai URL trực quan (CompareUrlsActivity).
 */
public class CompareUrlsActivity extends AppCompatActivity {

    public static final String EXTRA_FIRST_URL = "com.team.safescan.ui.report.EXTRA_FIRST_URL";
    public static final String EXTRA_SECOND_URL = "com.team.safescan.ui.report.EXTRA_SECOND_URL";

    private String firstUrl = "";
    private String secondUrl = "";
    private OfflineAnalyzer offlineAnalyzer;

    private final UrlComparator comparator = new UrlComparator();
    private final TimeProvider timeProvider = new TimeProvider();

    private TextInputEditText inputUrl1;
    private TextInputEditText inputUrl2;

    private LinearLayout resultContainer;
    private MaterialCardView verdictCard;
    private TextView verdictTitleView;
    private TextView verdictExplanationView;

    private MaterialCardView charDiffCard;
    private TextView host1HighlightedView;
    private TextView host2HighlightedView;
    private TextView charDiffDetailsView;

    private MaterialCardView structureCard;
    private TextView structureBodyView;

    private MaterialCardView keyDiffsCard;
    private TextView keyDiffsTextView;

    public static Intent createIntent(Context context, String url1, String url2) {
        Intent intent = new Intent(context, CompareUrlsActivity.class);
        if (url1 != null) {
            intent.putExtra(EXTRA_FIRST_URL, url1);
        }
        if (url2 != null) {
            intent.putExtra(EXTRA_SECOND_URL, url2);
        }
        return intent;
    }

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        EdgeToEdge.enable(this);
        setContentView(R.layout.activity_report_compare);

        View rootView = findViewById(R.id.report_compare_root);
        ViewCompat.setOnApplyWindowInsetsListener(rootView, (v, insets) -> {
            Insets systemBars = insets.getInsets(WindowInsetsCompat.Type.systemBars());
            v.setPadding(systemBars.left, systemBars.top, systemBars.right, systemBars.bottom);
            return insets;
        });

        offlineAnalyzer = ReportFeatureBinder.getOfflineAnalyzer();

        bindViews();
        setupToolbar();
        setupInteractions();
        prefillFromIntent();
    }

    private void bindViews() {
        inputUrl1 = findViewById(R.id.report_compare_input_url1);
        inputUrl2 = findViewById(R.id.report_compare_input_url2);

        resultContainer = findViewById(R.id.report_compare_result_container);
        verdictCard = findViewById(R.id.report_compare_verdict_card);
        verdictTitleView = findViewById(R.id.report_compare_verdict_title);
        verdictExplanationView = findViewById(R.id.report_compare_verdict_explanation);

        charDiffCard = findViewById(R.id.report_compare_char_diff_card);
        host1HighlightedView = findViewById(R.id.report_compare_host1_highlighted);
        host2HighlightedView = findViewById(R.id.report_compare_host2_highlighted);
        charDiffDetailsView = findViewById(R.id.report_compare_char_diff_details);

        structureCard = findViewById(R.id.report_compare_structure_card);
        structureBodyView = findViewById(R.id.report_compare_structure_body);

        keyDiffsCard = findViewById(R.id.report_compare_key_diffs_card);
        keyDiffsTextView = findViewById(R.id.report_compare_key_diffs_text);
    }

    private void setupToolbar() {
        MaterialToolbar toolbar = findViewById(R.id.report_compare_toolbar);
        toolbar.setNavigationOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                finish();
            }
        });
    }

    private void setupInteractions() {
        MaterialButton runBtn = findViewById(R.id.report_compare_btn_run);
        MaterialButton swapBtn = findViewById(R.id.report_compare_btn_swap);

        runBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                compare(getText(inputUrl1), getText(inputUrl2));
            }
        });

        swapBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                String u1 = getText(inputUrl1);
                String u2 = getText(inputUrl2);
                inputUrl1.setText(u2);
                inputUrl2.setText(u1);
                if (!u1.isEmpty() && !u2.isEmpty()) {
                    compare(u2, u1);
                }
            }
        });

        findViewById(R.id.report_compare_chip_homograph).setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                applySample(
                        "https://vietcombank.com.vn/login",
                        "https://vietcomb\u0430nk.com.vn/login"
                );
            }
        });

        findViewById(R.id.report_compare_chip_lookalike).setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                applySample(
                        "https://momo.vn/khuyen-mai",
                        "https://m0mo.vn/khuyen-mai"
                );
            }
        });

        findViewById(R.id.report_compare_chip_at).setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                applySample(
                        "https://vietcombank.com.vn/xac-thuc",
                        "https://vietcombank.com.vn@login-verify.xyz/xac-thuc"
                );
            }
        });

        findViewById(R.id.report_compare_chip_subdomain).setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                applySample(
                        "https://dichvucong.gov.vn/ho-so",
                        "https://dichvucong.gov.vn.capnhat-dinhdanh.top/ho-so"
                );
            }
        });
    }

    private void prefillFromIntent() {
        Intent intent = getIntent();
        String u1 = intent != null ? intent.getStringExtra(EXTRA_FIRST_URL) : null;
        String u2 = intent != null ? intent.getStringExtra(EXTRA_SECOND_URL) : null;
        if (u1 != null && !u1.trim().isEmpty()) {
            inputUrl1.setText(u1.trim());
        }
        if (u2 != null && !u2.trim().isEmpty()) {
            inputUrl2.setText(u2.trim());
        }
        if (u1 != null && !u1.trim().isEmpty() && u2 != null && !u2.trim().isEmpty()) {
            compare(u1.trim(), u2.trim());
        }
    }

    private void applySample(String url1, String url2) {
        inputUrl1.setText(url1);
        inputUrl2.setText(url2);
        compare(url1, url2);
    }

    private void compare(String url1, String url2) {
        this.firstUrl = url1 != null ? url1.trim() : "";
        this.secondUrl = url2 != null ? url2.trim() : "";

        OfflineAnalysisResult off1 = analyzeViaOfflineEngine(this.firstUrl);
        OfflineAnalysisResult off2 = analyzeViaOfflineEngine(this.secondUrl);
        String resolvedDomain1 = off1 != null ? off1.getRegisteredDomain() : null;
        String resolvedDomain2 = off2 != null ? off2.getRegisteredDomain() : null;

        UrlComparator.ComparisonResult result = comparator.compare(
                this.firstUrl,
                this.secondUrl,
                resolvedDomain1,
                resolvedDomain2
        );
        renderResult(result, off1, off2);
    }

    private OfflineAnalysisResult analyzeViaOfflineEngine(String url) {
        if (offlineAnalyzer == null || url == null || url.isEmpty()) {
            return null;
        }
        try {
            String candidate = url;
            if (!candidate.contains("://") && !candidate.contains(":")) {
                candidate = "https://" + candidate;
            }
            ScanRequest req = new ScanRequest(
                    UUID.randomUUID().toString(),
                    InputSource.TEXT,
                    candidate,
                    timeProvider.nowIso(),
                    false
            );
            return offlineAnalyzer.analyze(req);
        } catch (RuntimeException ignored) {
            return null;
        }
    }

    private void renderResult(UrlComparator.ComparisonResult result,
                              OfflineAnalysisResult off1,
                              OfflineAnalysisResult off2) {
        resultContainer.setVisibility(View.VISIBLE);
        renderVerdict(result);

        if (result.getStatus() == UrlComparator.ComparisonStatus.INVALID_INPUT) {
            charDiffCard.setVisibility(View.GONE);
            structureCard.setVisibility(View.GONE);
            List<String> messages = new ArrayList<>();
            if (!result.getUrl1().isValid()) messages.add("Đường dẫn thứ nhất không hợp lệ. Hãy kiểm tra lại địa chỉ.");
            if (!result.getUrl2().isValid()) messages.add("Đường dẫn thứ hai không hợp lệ. Hãy kiểm tra lại địa chỉ.");
            renderKeyDiffs(messages);
            return;
        }

        charDiffCard.setVisibility(View.VISIBLE);
        structureCard.setVisibility(View.VISIBLE);

        UrlComparator.ParsedUrl p1 = result.getUrl1();
        UrlComparator.ParsedUrl p2 = result.getUrl2();

        host1HighlightedView.setText(DomainHighlightHelper.highlightCharIndices(
                this,
                p1.getUnicodeHost(),
                result.getHost1DiffIndices()
        ));
        host2HighlightedView.setText(DomainHighlightHelper.highlightCharIndices(
                this,
                p2.getUnicodeHost(),
                result.getHost2DiffIndices()
        ));

        List<UrlComparator.CharDifference> diffs = result.getCharDifferences();
        if (diffs.isEmpty()) {
            charDiffDetailsView.setText("Hai phần tên miền khớp nhau hoàn toàn về từng ký tự.");
        } else {
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < diffs.size(); i++) {
                if (i > 0) {
                    sb.append('\n');
                }
                sb.append("• ").append(diffs.get(i).getDescription());
            }
            charDiffDetailsView.setText(sb.toString());
        }

        structureBodyView.setText(buildStructureTableText(p1, p2, off1, off2));

        List<String> combinedNotes = new ArrayList<>(result.getKeyDifferences());
        if (off1 != null && off1.getFindings() != null && !off1.getFindings().isEmpty()) {
            combinedNotes.add("Đường dẫn 1 có " + off1.getFindings().size() + " dấu hiệu đáng ngờ.");
        }
        if (off2 != null && off2.getFindings() != null && !off2.getFindings().isEmpty()) {
            combinedNotes.add("Đường dẫn 2 có " + off2.getFindings().size() + " dấu hiệu đáng ngờ.");
        }
        renderKeyDiffs(combinedNotes);
    }

    private void renderVerdict(UrlComparator.ComparisonResult result) {
        int bgRes;
        int strokeRes;
        int titleRes;

        switch (result.getStatus()) {
            case HOMOGRAPH_OR_LOOKALIKE_SPOOF:
                bgRes = R.color.report_danger_bg;
                strokeRes = R.color.report_danger_border;
                titleRes = R.color.report_danger_text;
                break;
            case DIFFERENT_REAL_DOMAIN:
            case INVALID_INPUT:
                bgRes = R.color.report_warning_bg;
                strokeRes = R.color.report_warning_border;
                titleRes = R.color.report_warning_text;
                break;
            case IDENTICAL:
                bgRes = R.color.report_safe_bg;
                strokeRes = R.color.report_safe_border;
                titleRes = R.color.report_safe_text;
                break;
            case SAME_REAL_DOMAIN_DIFFERENT_DETAILS:
            default:
                bgRes = R.color.report_info_bg;
                strokeRes = R.color.report_info_border;
                titleRes = R.color.report_info_text;
                break;
        }

        verdictCard.setCardBackgroundColor(ContextCompat.getColor(this, bgRes));
        verdictCard.setStrokeColor(ContextCompat.getColor(this, strokeRes));
        verdictTitleView.setText(result.getVerdictTitle());
        verdictTitleView.setTextColor(ContextCompat.getColor(this, titleRes));
        verdictExplanationView.setText(result.getVerdictExplanation());
    }

    private void renderKeyDiffs(List<String> keyDiffs) {
        if (keyDiffs == null || keyDiffs.isEmpty()) {
            keyDiffsCard.setVisibility(View.GONE);
            return;
        }
        keyDiffsCard.setVisibility(View.VISIBLE);
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < keyDiffs.size(); i++) {
            if (i > 0) {
                sb.append('\n');
            }
            sb.append("• ").append(keyDiffs.get(i));
        }
        keyDiffsTextView.setText(sb.toString());
    }

    private static String buildStructureTableText(UrlComparator.ParsedUrl p1,
                                                  UrlComparator.ParsedUrl p2,
                                                  OfflineAnalysisResult off1,
                                                  OfflineAnalysisResult off2) {
        StringBuilder sb = new StringBuilder();
        appendRow(sb, "Giao thức", valOrDash(p1.getScheme()), valOrDash(p2.getScheme()));
        appendRow(sb, "Phần trước @", valOrDash(p1.getUserInfoBeforeAt()), valOrDash(p2.getUserInfoBeforeAt()));
        appendRow(sb, "Tên miền phụ", valOrDash(p1.getSubdomain()), valOrDash(p2.getSubdomain()));
        appendRow(sb, "Tên miền chính", valOrDash(p1.getRealDomain()), valOrDash(p2.getRealDomain()));
        appendRow(sb, "Dạng hệ thống (Punycode)", valOrDash(p1.getPunycodeHost()), valOrDash(p2.getPunycodeHost()));
        appendRow(sb, "Đường dẫn", valOrDash(p1.getPathAndQuery()), valOrDash(p2.getPathAndQuery()));
        if (off1 != null && off2 != null) {
            appendRow(sb, "Phân tích ngoại tuyến",
                    formatOfflineSummary(off1),
                    formatOfflineSummary(off2));
        }
        return sb.toString().trim();
    }

    private static String formatOfflineSummary(OfflineAnalysisResult off) {
        int count = off.getFindings() != null ? off.getFindings().size() : 0;
        if (off.getOfflineStatus() == OfflineStatus.SUSPICIOUS_INDICATORS_FOUND) {
            return "Đáng ngờ (" + count + " dấu hiệu)";
        }
        if (off.getOfflineStatus() == OfflineStatus.INVALID_URL) {
            return "Không hợp lệ";
        }
        return "Chưa phát hiện dấu hiệu đáng ngờ";
    }

    private static void appendRow(StringBuilder sb, String label, String v1, String v2) {
        sb.append(label).append(":\n");
        sb.append("  Đường dẫn 1: ").append(v1).append('\n');
        sb.append("  Đường dẫn 2: ").append(v2).append("\n\n");
    }

    private static String valOrDash(String s) {
        return (s == null || s.isEmpty()) ? "(không có)" : s;
    }

    private static String getText(TextInputEditText editText) {
        return editText.getText() != null ? editText.getText().toString().trim() : "";
    }
}
