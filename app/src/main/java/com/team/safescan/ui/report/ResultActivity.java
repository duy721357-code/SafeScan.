package com.team.safescan.ui.report;

import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.DialogInterface;
import android.content.Intent;
import android.content.res.ColorStateList;
import android.os.Bundle;
import android.view.View;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.TextView;
import android.widget.Toast;

import androidx.activity.EdgeToEdge;
import androidx.annotation.NonNull;
import androidx.appcompat.app.AlertDialog;
import androidx.appcompat.app.AppCompatActivity;
import androidx.core.content.ContextCompat;
import androidx.core.graphics.Insets;
import androidx.core.view.ViewCompat;
import androidx.core.view.WindowInsetsCompat;
import androidx.recyclerview.widget.LinearLayoutManager;
import androidx.recyclerview.widget.RecyclerView;

import com.google.android.material.appbar.MaterialToolbar;
import com.google.android.material.button.MaterialButton;
import com.google.android.material.card.MaterialCardView;
import com.team.safescan.R;
import com.team.safescan.data.repository.ReportRepository;
import com.team.safescan.data.repository.ScanRepository;
import com.team.safescan.domain.analysis.ReportBuilder;
import com.team.safescan.domain.analysis.RiskAnalyzer;
import com.team.safescan.domain.analysis.ScanCoordinator;
import com.team.safescan.domain.model.Finding;
import com.team.safescan.domain.model.InputSource;
import com.team.safescan.domain.model.OnlineStatus;
import com.team.safescan.domain.model.ScanReport;
import com.team.safescan.domain.model.SyncStatus;
import com.team.safescan.ui.education.EducationHostActivity;
import com.team.safescan.ui.account.SyncRequestDialog;

import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Màn hình Kết quả báo cáo (ResultActivity).
 * Nạp ScanReport qua {@code reportId} từ {@link ScanCoordinator} (quét mới) hoặc {@link ReportRepository} (lịch sử).
 */
public class ResultActivity extends AppCompatActivity {

    public static final String EXTRA_REPORT_ID = "com.team.safescan.ui.report.EXTRA_REPORT_ID";

    private static final String STATE_REPORT_ID = "state_result_report_id";
    private static final String STATE_FROM_HISTORY = "state_result_from_history";
    private static final String STATE_AUTO_SAVED = "state_result_auto_saved";
    private static final String STATE_STATUS_TEXT = "state_result_status_text";

    private String currentReportId;
    private ScanReport report;
    private ScanRepository repository;
    private SyncRequestDialog syncDialog;
    private final Runnable historyChanged = this::refreshSyncState;
    private long refreshGeneration;
    private ScanCoordinator coordinator;
    private ExecutorService executor;
    private TextView statusView;

    private final RiskAnalyzer riskAnalyzer = new RiskAnalyzer();
    private final ReportBuilder reportBuilder = new ReportBuilder();

    private boolean openedFromHistory = false;
    private boolean hasAutoSavedLocal = false;
    private String currentStatusText = "";

    private MaterialCardView heroCard;
    private ImageView heroIcon;
    private TextView riskBadgeView;
    private TextView timestampView;
    private TextView riskTitleView;
    private TextView riskSummaryView;

    private TextView registeredDomainView;
    private LinearLayout hostnameContainer;
    private TextView hostnameTextView;
    private TextView displayUrlView;

    private ImageView onlineIconView;
    private TextView onlineTitleView;
    private TextView onlineExplanationView;

    private TextView findingsHeaderView;
    private TextView findingsEmptyView;
    private RecyclerView findingsRecycler;
    private FindingAdapter findingAdapter;

    private TextView recommendationsView;

    private MaterialButton detailsButton;
    private MaterialButton syncButton;
    private MaterialButton shareButton;
    private MaterialButton compareButton;
    private MaterialButton guideButton;

    public static Intent createIntent(Context context, String reportId) {
        Intent intent = new Intent(context, ResultActivity.class);
        intent.putExtra(EXTRA_REPORT_ID, reportId);
        return intent;
    }

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        EdgeToEdge.enable(this);
        setContentView(R.layout.activity_report_result);

        View rootView = findViewById(R.id.report_result_root);
        ViewCompat.setOnApplyWindowInsetsListener(rootView, (v, insets) -> {
            Insets systemBars = insets.getInsets(WindowInsetsCompat.Type.systemBars());
            v.setPadding(systemBars.left, systemBars.top, systemBars.right, systemBars.bottom);
            return insets;
        });

        repository = ScanRepository.getInstance(this);
        syncDialog = new SyncRequestDialog(this);
        coordinator = ReportFeatureBinder.getCoordinator();
        executor = Executors.newSingleThreadExecutor();

        bindViews();
        setupToolbar();
        setupRecycler();
        setupActions();
        syncButton.setEnabled(false);

        if (savedInstanceState != null) {
            currentReportId = savedInstanceState.getString(STATE_REPORT_ID);
            openedFromHistory = savedInstanceState.getBoolean(STATE_FROM_HISTORY, false);
            // A rotation must not assume a pending database write completed.
            hasAutoSavedLocal = false;
            currentStatusText = savedInstanceState.getString(STATE_STATUS_TEXT, "");
        }
        if (currentReportId == null || currentReportId.trim().isEmpty()) {
            currentReportId = getIntent().getStringExtra(EXTRA_REPORT_ID);
        }
        loadReport(currentReportId);
    }

    @Override
    protected void onSaveInstanceState(@NonNull Bundle outState) {
        super.onSaveInstanceState(outState);
        if (currentReportId != null) {
            outState.putString(STATE_REPORT_ID, currentReportId);
        }
        outState.putBoolean(STATE_FROM_HISTORY, openedFromHistory);
        outState.putBoolean(STATE_AUTO_SAVED, hasAutoSavedLocal);
        outState.putString(STATE_STATUS_TEXT, currentStatusText);
    }

    @Override protected void onStart() {
        super.onStart();
        repository.addHistoryListener(historyChanged);
        refreshSyncState();
    }

    @Override protected void onStop() {
        repository.removeHistoryListener(historyChanged);
        refreshGeneration++;
        if (syncDialog != null) syncDialog.dismiss();
        super.onStop();
    }

    @Override
    protected void onDestroy() {
        if (syncDialog != null) syncDialog.close();
        super.onDestroy();
        if (executor != null) {
            executor.shutdownNow();
        }
    }

    private void bindViews() {
        heroCard = findViewById(R.id.report_result_hero_card);
        heroIcon = findViewById(R.id.report_result_hero_icon);
        riskBadgeView = findViewById(R.id.report_result_risk_badge);
        timestampView = findViewById(R.id.report_result_timestamp);
        riskTitleView = findViewById(R.id.report_result_risk_title);
        riskSummaryView = findViewById(R.id.report_result_risk_summary);
        statusView = findViewById(R.id.report_result_status_view);

        registeredDomainView = findViewById(R.id.report_result_registered_domain);
        hostnameContainer = findViewById(R.id.report_result_hostname_container);
        hostnameTextView = findViewById(R.id.report_result_hostname_text);
        displayUrlView = findViewById(R.id.report_result_display_url);

        onlineIconView = findViewById(R.id.report_result_online_icon);
        onlineTitleView = findViewById(R.id.report_result_online_title);
        onlineExplanationView = findViewById(R.id.report_result_online_explanation);

        findingsHeaderView = findViewById(R.id.report_result_findings_header);
        findingsEmptyView = findViewById(R.id.report_result_findings_empty);
        findingsRecycler = findViewById(R.id.report_result_findings_recycler);

        recommendationsView = findViewById(R.id.report_result_recommendations_text);

        detailsButton = findViewById(R.id.report_result_btn_details);
        syncButton = findViewById(R.id.report_result_btn_save);
        shareButton = findViewById(R.id.report_result_btn_share);
        compareButton = findViewById(R.id.report_result_btn_compare);
        guideButton = findViewById(R.id.report_result_btn_guide);
    }

    private void setupToolbar() {
        MaterialToolbar toolbar = findViewById(R.id.report_result_toolbar);
        toolbar.setNavigationOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                finish();
            }
        });
    }

    private void setupRecycler() {
        findingsRecycler.setLayoutManager(new LinearLayoutManager(this));
        findingAdapter = new FindingAdapter(new FindingAdapter.OnRuleGuideClickListener() {
            @Override
            public void onOpenGuide(String ruleCode) {
                startActivity(EducationHostActivity.createIntent(ResultActivity.this, ruleCode));
            }
        });
        findingsRecycler.setAdapter(findingAdapter);
    }

    private void loadReport(final String reportId) {
        if (reportId == null || reportId.trim().isEmpty()) {
            Toast.makeText(this, R.string.report_toast_not_found, Toast.LENGTH_SHORT).show();
            finish();
            return;
        }

        // 1. Báo cáo mới quét: lấy từ pendingReports của ScanCoordinator -> render ngay & tự động lưu cục bộ
        ScanReport pending = coordinator != null ? coordinator.getPendingReport(reportId) : null;
        if (pending != null) {
            openedFromHistory = false;
            report = pending;
            render(report);
            autoSaveLocalToRepository(report);
            return;
        }

        // 2. Báo cáo mở lại từ lịch sử: tìm trong ReportRepository
        openedFromHistory = true;
        hasAutoSavedLocal = true;
        executor.execute(new Runnable() {
            @Override
            public void run() {
                ScanReport loaded = null;
                try { loaded = repository.findById(reportId); } catch (RuntimeException ignored) { }
                final ScanReport stored = loaded;
                runOnUiThread(new Runnable() {
                    @Override
                    public void run() {
                        if (isFinishing() || isDestroyed()) {
                            return;
                        }
                        if (stored == null) {
                            Toast.makeText(ResultActivity.this,
                                    R.string.report_toast_not_found,
                                    Toast.LENGTH_SHORT).show();
                            finish();
                            return;
                        }
                        report = stored;
                        render(report);
                        updateStatusView(buildStatusText(report, true));
                    }
                });
            }
        });
    }

    private void autoSaveLocalToRepository(final ScanReport targetReport) {
        if (targetReport == null || hasAutoSavedLocal || repository == null) {
            return;
        }
        syncButton.setEnabled(false);
        updateStatusView(getString(R.string.report_status_auto_saving));

        repository.execute(new Runnable() {
            @Override
            public void run() {
                try {
                    if (repository.findById(targetReport.getReportId()) == null) repository.saveLocal(targetReport);
                    if (coordinator != null) {
                        coordinator.releasePendingReport(targetReport.getReportId());
                    }
                    final ScanReport savedSnapshot = repository.findById(targetReport.getReportId());
                    runOnUiThread(new Runnable() {
                        @Override
                        public void run() {
                            if (isFinishing() || isDestroyed()) {
                                return;
                            }
                            if (savedSnapshot != null) {
                                report = savedSnapshot;
                                hasAutoSavedLocal = true;
                                render(report);
                            }
                            updateStatusView(savedSnapshot == null ? getString(R.string.report_status_auto_error) : buildStatusText(report, false));
                        }
                    });
                } catch (Exception e) {
                    runOnUiThread(new Runnable() {
                        @Override
                        public void run() {
                            if (isFinishing() || isDestroyed()) {
                                return;
                            }
                            updateStatusView(getString(R.string.report_status_auto_error));
                        }
                    });
                }
            }
        });
    }

    private void render(ScanReport scanReport) {
        renderHeroSection(scanReport);
        renderDomainInspector(scanReport);
        renderOnlineSection(scanReport);
        renderFindingsSection(scanReport);
        String advice = !safe(scanReport.getRecommendedAction()).isEmpty()
                ? scanReport.getRecommendedAction()
                : riskAnalyzer.recommendForReport(scanReport);
        recommendationsView.setText(advice);
        updateSyncButtonState(effectiveSync(scanReport));
    }

    private void renderHeroSection(ScanReport scanReport) {
        int bgColorRes;
        int strokeColorRes;
        int accentTextRes;
        int iconRes;
        String badgeLabel;

        if (riskAnalyzer.isHighRisk(scanReport)) {
            bgColorRes = R.color.report_danger_bg;
            strokeColorRes = R.color.report_danger_border;
            accentTextRes = R.color.report_danger_text;
            iconRes = R.drawable.report_ic_shield_danger;
            badgeLabel = "MỨC ĐỘ: NGUY HIỂM";
        } else if (riskAnalyzer.isInvalidUrl(scanReport)) {
            bgColorRes = R.color.report_neutral_bg;
            strokeColorRes = R.color.report_neutral_border;
            accentTextRes = R.color.report_neutral_text;
            iconRes = R.drawable.report_ic_error;
            badgeLabel = "ĐƯỜNG DẪN KHÔNG HỢP LỆ";
        } else if (riskAnalyzer.isSuspicious(scanReport)) {
            bgColorRes = R.color.report_warning_bg;
            strokeColorRes = R.color.report_warning_border;
            accentTextRes = R.color.report_warning_text;
            iconRes = R.drawable.report_ic_shield_warning;
            badgeLabel = "MỨC ĐỘ: ĐÁNG NGỜ";
        } else if (scanReport.getOnlineStatus() == OnlineStatus.NO_KNOWN_THREAT) {
            bgColorRes = R.color.report_safe_bg;
            strokeColorRes = R.color.report_safe_border;
            accentTextRes = R.color.report_safe_text;
            iconRes = R.drawable.report_ic_shield_safe;
            badgeLabel = "CHƯA PHÁT HIỆN BẤT THƯỜNG";
        } else {
            bgColorRes = R.color.report_info_bg;
            strokeColorRes = R.color.report_info_border;
            accentTextRes = R.color.report_info_text;
            iconRes = R.drawable.report_ic_shield_info;
            badgeLabel = "KIỂM TRA NGOẠI TUYẾN";
        }

        int accentColor = ContextCompat.getColor(this, accentTextRes);
        heroCard.setCardBackgroundColor(ContextCompat.getColor(this, bgColorRes));
        heroCard.setStrokeColor(ContextCompat.getColor(this, strokeColorRes));
        heroIcon.setImageResource(iconRes);
        heroIcon.setImageTintList(ColorStateList.valueOf(accentColor));

        riskBadgeView.setText(badgeLabel);
        riskBadgeView.setTextColor(accentColor);

        String formattedTime = DomainHighlightHelper.formatTimestamp(scanReport.getCreatedAt());
        String sourceLabel = formatInputSource(scanReport.getInputSource());
        String timeMeta = !formattedTime.isEmpty()
                ? formattedTime + " • " + sourceLabel
                : sourceLabel;
        timestampView.setText(timeMeta);

        riskTitleView.setText(reportBuilder.buildHeadline(scanReport));
        riskTitleView.setTextColor(accentColor);
        riskSummaryView.setText(reportBuilder.buildSummary(scanReport));
    }

    private void renderDomainInspector(ScanReport scanReport) {
        String regDomain = !safe(scanReport.getRegisteredDomain()).isEmpty()
                ? scanReport.getRegisteredDomain()
                : safe(scanReport.getHostname());
        registeredDomainView.setText(DomainHighlightHelper.highlightFindingsOnHostname(
                this,
                regDomain.isEmpty() ? "(Không xác định)" : regDomain,
                scanReport.getFindings()
        ));

        String host = safe(scanReport.getHostname());
        if (!host.isEmpty() && !host.equalsIgnoreCase(regDomain)) {
            hostnameContainer.setVisibility(View.VISIBLE);
            hostnameTextView.setText(DomainHighlightHelper.highlightFindingsOnHostname(
                    this,
                    host,
                    scanReport.getFindings()
            ));
        } else {
            hostnameContainer.setVisibility(View.GONE);
        }

        displayUrlView.setText(!safe(scanReport.getDisplayUrl()).isEmpty()
                ? scanReport.getDisplayUrl()
                : "(Không có đường dẫn hiển thị)");
    }

    private void renderOnlineSection(ScanReport scanReport) {
        OnlineStatus status = scanReport.getOnlineStatus();
        int colorRes;
        int iconRes;
        String statusTitle;

        switch (status) {
            case THREAT_FOUND:
                colorRes = R.color.report_danger_text;
                iconRes = R.drawable.report_ic_shield_danger;
                statusTitle = "Phát hiện nguy cơ trực tuyến";
                break;
            case NO_KNOWN_THREAT:
                colorRes = R.color.report_safe_text;
                iconRes = R.drawable.report_ic_shield_safe;
                statusTitle = "Chưa phát hiện nguy cơ đã biết";
                break;
            case API_ERROR:
            case TIMEOUT:
                colorRes = R.color.report_warning_text;
                iconRes = R.drawable.report_ic_error;
                statusTitle = status == OnlineStatus.TIMEOUT
                        ? "Quá thời gian chờ phản hồi"
                        : "Không thể kiểm tra trực tuyến";
                break;
            case OFFLINE:
                colorRes = R.color.report_neutral_text;
                iconRes = R.drawable.report_ic_wifi_off;
                statusTitle = "Không có kết nối mạng";
                break;
            case IN_PROGRESS:
                colorRes = R.color.report_info_text;
                iconRes = R.drawable.report_ic_globe;
                statusTitle = "Đang kiểm tra trực tuyến";
                break;
            case NOT_REQUESTED:
            default:
                colorRes = R.color.report_info_text;
                iconRes = R.drawable.report_ic_globe;
                statusTitle = "Chưa kiểm tra trực tuyến";
                break;
        }

        int tint = ContextCompat.getColor(this, colorRes);
        onlineIconView.setImageResource(iconRes);
        onlineIconView.setImageTintList(ColorStateList.valueOf(tint));
        onlineTitleView.setText(statusTitle);
        onlineTitleView.setTextColor(tint);
        onlineExplanationView.setText(riskAnalyzer.onlineMessage(scanReport.getOnlineResult()));
    }

    private void renderFindingsSection(ScanReport scanReport) {
        int count = scanReport.getFindings() != null ? scanReport.getFindings().size() : 0;
        findingsHeaderView.setText(getString(R.string.report_section_evidence_fmt, count));
        findingAdapter.submitList(scanReport.getFindings());
        guideButton.setText(count > 0 ? R.string.report_btn_guide_detected : R.string.report_btn_guide);
        if (count == 0) {
            findingsEmptyView.setVisibility(View.VISIBLE);
            findingsRecycler.setVisibility(View.GONE);
        } else {
            findingsEmptyView.setVisibility(View.GONE);
            findingsRecycler.setVisibility(View.VISIBLE);
        }
    }

    private void updateStatusView(String text) {
        currentStatusText = text != null ? text : "";
        if (currentStatusText.isEmpty()) {
            statusView.setVisibility(View.GONE);
        } else {
            statusView.setVisibility(View.VISIBLE);
            statusView.setText(currentStatusText);
        }
    }

    private String buildStatusText(ScanReport scanReport, boolean fromHistory) {
        if (scanReport == null) {
            return "";
        }
        if (effectiveSync(scanReport) == SyncStatus.SYNCED) {
            return getString(R.string.report_status_synced);
        }
        if (effectiveSync(scanReport) == SyncStatus.PENDING) {
            return getString(R.string.report_status_sync_pending);
        }
        if (effectiveSync(scanReport) == SyncStatus.ERROR) return getString(R.string.report_status_sync_error);
        return fromHistory
                ? getString(R.string.report_status_from_history)
                : getString(R.string.report_status_auto_saved);
    }

    private void updateSyncButtonState(SyncStatus syncStatus) {
        if (syncStatus == SyncStatus.SYNCED) {
            syncButton.setText(R.string.report_btn_synced);
            syncButton.setIconResource(R.drawable.report_ic_saved);
            syncButton.setEnabled(false);
        } else if (syncStatus == SyncStatus.PENDING) {
            syncButton.setText(R.string.report_btn_saved);
            syncButton.setIconResource(R.drawable.report_ic_saved);
            syncButton.setEnabled(false);
        } else {
            syncButton.setText(syncStatus == SyncStatus.ERROR ? R.string.report_btn_retry : R.string.report_btn_save);
            syncButton.setIconResource(R.drawable.report_ic_save);
            syncButton.setEnabled(hasAutoSavedLocal);
        }
    }

    private void setupActions() {
        detailsButton.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                openDetails();
            }
        });

        syncButton.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                syncReport();
            }
        });

        shareButton.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                shareReport();
            }
        });

        compareButton.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                openComparison();
            }
        });

        guideButton.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                String ruleCode = (report != null && report.getFindings() != null && !report.getFindings().isEmpty())
                        ? report.getFindings().get(0).getRuleCode()
                        : null;
                startActivity(EducationHostActivity.createIntent(ResultActivity.this, ruleCode));
            }
        });
    }

    private SyncStatus effectiveSync(ScanReport value) {
        if (value != null && repository.syncedForCurrentUser(value)) return SyncStatus.SYNCED;
        if (value != null && repository.pendingForCurrentUser(value)) return SyncStatus.PENDING;
        if (value != null && repository.failedForCurrentUser(value)) return SyncStatus.ERROR;
        return SyncStatus.LOCAL;
    }

    private void refreshSyncState() {
        final String id = currentReportId;
        if (id == null || isFinishing() || isDestroyed()) return;
        final long token = ++refreshGeneration;
        repository.execute(() -> {
            ScanReport value;
            try { value = repository.findById(id); }
            catch (RuntimeException e) { return; }
            runOnUiThread(() -> {
                if (token != refreshGeneration || isFinishing() || isDestroyed()) return;
                if (value == null) {
                    syncButton.setEnabled(false);
                    return;
                }
                report = value;
                hasAutoSavedLocal = true;
                updateSyncButtonState(effectiveSync(value));
                updateStatusView(buildStatusText(value, openedFromHistory));
            });
        });
    }

    private void syncReport() {
        if (report == null || !hasAutoSavedLocal) return;
        syncDialog.request(report.getReportId());
    }

    private void shareReport() {
        if (report == null) {
            return;
        }
        final String shareText = reportBuilder.buildShareableText(report);
        String[] options = new String[]{
                getString(R.string.report_share_via_apps),
                getString(R.string.report_share_copy_text)
        };
        new AlertDialog.Builder(this)
                .setTitle(R.string.report_share_dialog_title)
                .setItems(options, new DialogInterface.OnClickListener() {
                    @Override
                    public void onClick(DialogInterface dialog, int which) {
                        if (which == 0) {
                            Intent shareIntent = new Intent(Intent.ACTION_SEND);
                            shareIntent.setType("text/plain");
                            shareIntent.putExtra(Intent.EXTRA_SUBJECT, "Báo cáo SafeScan");
                            shareIntent.putExtra(Intent.EXTRA_TEXT, shareText);
                            startActivity(Intent.createChooser(
                                    shareIntent,
                                    getString(R.string.report_share_chooser_title)
                            ));
                        } else {
                            ClipboardManager clipboard = (ClipboardManager)
                                    getSystemService(Context.CLIPBOARD_SERVICE);
                            if (clipboard != null) {
                                ClipData clip = ClipData.newPlainText("SafeScan Report", shareText);
                                clipboard.setPrimaryClip(clip);
                                Toast.makeText(
                                        ResultActivity.this,
                                        R.string.report_copied_toast,
                                        Toast.LENGTH_SHORT
                                ).show();
                            }
                        }
                    }
                })
                .show();
    }

    private void openDetails() {
        if (report == null) {
            return;
        }
        startActivity(ReportDetailActivity.createIntent(this, report.getReportId()));
    }

    private void openComparison() {
        if (report == null) {
            return;
        }
        String officialBrandSuggestion = "";
        if (report.getFindings() != null) {
            for (Finding f : report.getFindings()) {
                if (f != null && !safe(f.getComparedTo()).isEmpty()) {
                    String compared = f.getComparedTo();
                    officialBrandSuggestion = compared.startsWith("http")
                            ? compared
                            : "https://" + compared;
                    break;
                }
            }
        }
        startActivity(CompareUrlsActivity.createIntent(
                this,
                officialBrandSuggestion,
                safe(report.getDisplayUrl())
        ));
    }

    private static String formatInputSource(InputSource source) {
        if (source == null) {
            return "Nhập tay";
        }
        switch (source) {
            case CAMERA:
                return "Quét mã QR";
            case IMAGE:
                return "Chọn ảnh QR";
            case SHARE:
                return "Chia sẻ từ ứng dụng khác";
            case TEXT:
            default:
                return "Nhập tay";
        }
    }

    private static String safe(String s) {
        return s == null ? "" : s;
    }
}
