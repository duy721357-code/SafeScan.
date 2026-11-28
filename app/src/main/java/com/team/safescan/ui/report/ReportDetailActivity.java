package com.team.safescan.ui.report;

import android.content.Context;
import android.content.Intent;
import android.os.Bundle;
import android.view.View;
import android.widget.TextView;
import android.widget.Toast;

import androidx.activity.EdgeToEdge;
import androidx.appcompat.app.AppCompatActivity;
import androidx.core.graphics.Insets;
import androidx.core.view.ViewCompat;
import androidx.core.view.WindowInsetsCompat;
import androidx.recyclerview.widget.LinearLayoutManager;
import androidx.recyclerview.widget.RecyclerView;

import com.google.android.material.appbar.MaterialToolbar;
import com.team.safescan.R;
import com.team.safescan.data.repository.ReportRepository;
import com.team.safescan.data.repository.ScanRepository;
import com.team.safescan.domain.analysis.RiskAnalyzer;
import com.team.safescan.domain.analysis.ScanCoordinator;
import com.team.safescan.domain.model.Finding;
import com.team.safescan.domain.model.InputSource;
import com.team.safescan.domain.model.OfflineStatus;
import com.team.safescan.domain.model.OnlineAnalysisResult;
import com.team.safescan.domain.model.RdapResult;
import com.team.safescan.domain.model.ScanReport;
import com.team.safescan.ui.AnalysisText;
import com.team.safescan.ui.education.EducationHostActivity;

import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Màn hình Chi tiết bằng chứng phân tích (ReportDetailActivity).
 */
public class ReportDetailActivity extends AppCompatActivity {

    public static final String EXTRA_REPORT_ID = ResultActivity.EXTRA_REPORT_ID;

    private ScanReport report;
    private ReportRepository repository;
    private ScanCoordinator coordinator;
    private ExecutorService executor;

    private final RiskAnalyzer riskAnalyzer = new RiskAnalyzer();

    private TextView metaView;
    private TextView onlineMetaView;
    private TextView findingsTitleView;
    private TextView emptyView;
    private RecyclerView recyclerView;
    private FindingAdapter adapter;

    public static Intent createIntent(Context context, String reportId) {
        Intent intent = new Intent(context, ReportDetailActivity.class);
        intent.putExtra(EXTRA_REPORT_ID, reportId);
        return intent;
    }

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        EdgeToEdge.enable(this);
        setContentView(R.layout.activity_report_evidence_detail);

        View rootView = findViewById(R.id.report_evidence_detail_root);
        ViewCompat.setOnApplyWindowInsetsListener(rootView, (v, insets) -> {
            Insets systemBars = insets.getInsets(WindowInsetsCompat.Type.systemBars());
            v.setPadding(systemBars.left, systemBars.top, systemBars.right, systemBars.bottom);
            return insets;
        });

        repository = ReportFeatureBinder.getRepository();
        if (repository == null) {
            repository = ScanRepository.getInstance(this);
        }
        coordinator = ReportFeatureBinder.getCoordinator();
        executor = Executors.newSingleThreadExecutor();

        MaterialToolbar toolbar = findViewById(R.id.report_evidence_detail_toolbar);
        toolbar.setNavigationOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                finish();
            }
        });

        metaView = findViewById(R.id.report_evidence_detail_meta);
        onlineMetaView = findViewById(R.id.report_evidence_detail_online_meta);
        findingsTitleView = findViewById(R.id.report_evidence_detail_findings_title);
        emptyView = findViewById(R.id.report_evidence_detail_empty);
        recyclerView = findViewById(R.id.report_evidence_detail_recycler);

        recyclerView.setLayoutManager(new LinearLayoutManager(this));
        adapter = new FindingAdapter(new FindingAdapter.OnRuleGuideClickListener() {
            @Override
            public void onOpenGuide(String ruleCode) {
                startActivity(EducationHostActivity.createIntent(ReportDetailActivity.this, ruleCode));
            }
        });
        recyclerView.setAdapter(adapter);

        String reportId = getIntent().getStringExtra(EXTRA_REPORT_ID);
        loadReport(reportId);
    }

    @Override
    protected void onDestroy() {
        super.onDestroy();
        if (executor != null) {
            executor.shutdownNow();
        }
    }

    private void loadReport(final String reportId) {
        if (reportId == null || reportId.trim().isEmpty()) {
            Toast.makeText(this, R.string.report_toast_not_found, Toast.LENGTH_SHORT).show();
            finish();
            return;
        }

        ScanReport pending = coordinator != null ? coordinator.getPendingReport(reportId) : null;
        if (pending != null) {
            this.report = pending;
            renderDetails(pending);
            return;
        }

        executor.execute(new Runnable() {
            @Override
            public void run() {
                final ScanReport found = repository != null ? repository.findById(reportId) : null;
                runOnUiThread(new Runnable() {
                    @Override
                    public void run() {
                        if (isFinishing() || isDestroyed()) {
                            return;
                        }
                        if (found == null) {
                            Toast.makeText(ReportDetailActivity.this,
                                    R.string.report_toast_not_found,
                                    Toast.LENGTH_SHORT).show();
                            finish();
                            return;
                        }
                        report = found;
                        renderDetails(found);
                    }
                });
            }
        });
    }

    private void renderDetails(ScanReport scanReport) {
        StringBuilder meta = new StringBuilder();
        meta.append("Thời gian kiểm tra: ").append(valOrDash(DomainHighlightHelper.formatTimestamp(scanReport.getCreatedAt()))).append('\n');
        meta.append("Nguồn kiểm tra: ").append(formatSource(scanReport.getInputSource())).append('\n');
        meta.append("Phân tích ngoại tuyến: ").append(formatOfflineStatus(scanReport.getOfflineStatus())).append('\n');
        meta.append("Địa chỉ máy chủ: ").append(valOrDash(scanReport.getHostname())).append('\n');
        meta.append("Tên miền chính: ").append(valOrDash(scanReport.getRegisteredDomain())).append('\n');
        meta.append("Đường dẫn hiển thị: ").append(valOrDash(scanReport.getDisplayUrl()));
        metaView.setText(meta.toString());

        onlineMetaView.setText(buildOnlineDetailText(scanReport));
        renderFindings(scanReport.getFindings());
    }

    private String buildOnlineDetailText(ScanReport scanReport) {
        StringBuilder sb = new StringBuilder();
        sb.append(AnalysisText.onlineStatus(scanReport.getOnlineStatus())).append('\n');
        OnlineAnalysisResult online = scanReport.getOnlineResult();
        if (online != null) {
            if (!safe(online.getProvider()).isEmpty()) {
                sb.append("Dịch vụ kiểm tra: ").append(online.getProvider()).append('\n');
            }
            if (!safe(online.getCheckedAt()).isEmpty()) {
                sb.append("Thời điểm kiểm tra: ").append(DomainHighlightHelper.formatTimestamp(online.getCheckedAt())).append('\n');
            }
            if (online.getThreatTypes() != null && !online.getThreatTypes().isEmpty()) {
                sb.append("Loại nguy cơ: ")
                        .append(riskAnalyzer.translateThreatTypes(online.getThreatTypes()))
                        .append('\n');
            }
            RdapResult rdap = online.getRdapResult();
            if (rdap != null && RiskAnalyzer.RDAP_AVAILABLE.equalsIgnoreCase(safe(rdap.getStatus()))) {
                sb.append("\nThông tin đăng ký tên miền:\n");
                if (!safe(rdap.getRegistrar()).isEmpty()) {
                    sb.append("• Nhà đăng ký: ").append(rdap.getRegistrar()).append('\n');
                }
                if (!safe(rdap.getRegisteredAt()).isEmpty()) {
                    sb.append("• Ngày đăng ký: ").append(rdap.getRegisteredAt()).append('\n');
                }
                if (!safe(rdap.getUpdatedAt()).isEmpty()) {
                    sb.append("• Cập nhật gần nhất: ").append(rdap.getUpdatedAt()).append('\n');
                }

            }
        }
        if (online != null && online.getRdapResult() != null
                && !RiskAnalyzer.RDAP_AVAILABLE.equalsIgnoreCase(safe(online.getRdapResult().getStatus()))) {
            String registrationInfo = riskAnalyzer.summarizeRdap(online.getRdapResult(), scanReport.getCreatedAt());
            if (!registrationInfo.isEmpty()) sb.append('\n').append(registrationInfo);
        }
        return sb.toString().trim();
    }

    private void renderFindings(List<Finding> findings) {
        int count = findings != null ? findings.size() : 0;
        findingsTitleView.setText(getString(R.string.report_section_evidence_fmt, count));
        adapter.submitList(findings);
        if (count == 0) {
            emptyView.setVisibility(View.VISIBLE);
            recyclerView.setVisibility(View.GONE);
        } else {
            emptyView.setVisibility(View.GONE);
            recyclerView.setVisibility(View.VISIBLE);
        }
    }

    private static String formatSource(InputSource source) {
        if (source == null) {
            return "Nhập tay";
        }
        switch (source) {
            case CAMERA:
                return "Quét mã QR bằng camera";
            case IMAGE:
                return "Chọn ảnh chứa mã QR";
            case SHARE:
                return "Chia sẻ từ ứng dụng khác";
            case TEXT:
            default:
                return "Nhập đường dẫn trực tiếp";
        }
    }

    private static String formatOfflineStatus(OfflineStatus status) {
        if (status == null) {
            return "Chưa xác định";
        }
        switch (status) {
            case SUSPICIOUS_INDICATORS_FOUND:
                return "Phát hiện dấu hiệu đáng ngờ";
            case INVALID_URL:
                return "Đường dẫn không hợp lệ";
            case NO_INDICATOR_DETECTED:
            default:
                return "Chưa phát hiện dấu hiệu đáng ngờ";
        }
    }

    private static String safe(String s) {
        return s == null ? "" : s;
    }

    private static String valOrDash(String s) {
        return (s == null || s.isEmpty()) ? "(không có)" : s;
    }
}
