package com.team.safescan.ui.history;

import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.text.Editable;
import android.text.TextWatcher;
import android.view.View;
import android.widget.EditText;
import android.widget.ListView;
import android.widget.TextView;
import android.widget.Toast;
import androidx.appcompat.app.AlertDialog;
import androidx.fragment.app.Fragment;
import com.team.safescan.R;
import com.team.safescan.data.repository.ScanRepository;
import com.team.safescan.ui.AnalysisText;
import com.team.safescan.domain.model.OfflineStatus;
import com.team.safescan.domain.model.OnlineStatus;
import com.team.safescan.domain.analysis.RiskAnalyzer;
import com.team.safescan.domain.model.ScanReport;
import com.team.safescan.ui.report.ResultActivity;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;

public class HistoryFragment extends Fragment {
    private final Handler main = new Handler(Looper.getMainLooper());
    private ScanRepository repository;
    private HistoryAdapter adapter;
    private EditText searchInput;
    private TextView emptyTitle;
    private TextView emptyDescription;
    private List<ScanReport> reports = Collections.emptyList();
    private int selectedFilter;
    private boolean loading;
    private boolean loadFailed;
    private boolean deleting;
    private AlertDialog dialog;
    private long loadGeneration;
    private final Runnable historyChanged = this::reload;

    public HistoryFragment() { super(R.layout.fragment_history); }

    @Override public void onViewCreated(View view, Bundle savedInstanceState) {
        super.onViewCreated(view, savedInstanceState);
        repository = ScanRepository.getInstance(requireContext());
        adapter = new HistoryAdapter(requireContext());
        ListView list = view.findViewById(R.id.history_list);
        list.setAdapter(adapter);
        list.setEmptyView(view.findViewById(R.id.history_empty));
        searchInput = view.findViewById(R.id.history_search);
        emptyTitle = view.findViewById(R.id.history_empty_title);
        emptyDescription = view.findViewById(R.id.history_empty_description);
        searchInput.addTextChangedListener(new TextWatcher() {
            @Override public void beforeTextChanged(CharSequence s, int start, int count, int after) { }
            @Override public void onTextChanged(CharSequence s, int start, int before, int count) { applyFilter(); }
            @Override public void afterTextChanged(Editable s) { }
        });
        view.findViewById(R.id.btn_history_filter).setOnClickListener(v -> chooseFilter());
        view.findViewById(R.id.btn_history_delete).setOnClickListener(v -> confirmDelete(null));
        list.setOnItemClickListener((parent, row, position, id) -> {
            ScanReport selected = adapter.getItem(position);
            if (selected != null) {
                startActivity(ResultActivity.createIntent(requireContext(), selected.getReportId()));
            }
        });
        list.setOnItemLongClickListener((parent, row, position, id) -> {
            confirmDelete(adapter.getItem(position).getReportId());
            return true;
        });
    }

    @Override public void onStart() {
        super.onStart();
        repository.addHistoryListener(historyChanged);
    }

    @Override public void onResume() {
        super.onResume();
        reload();
    }

    @Override public void onStop() {
        repository.removeHistoryListener(historyChanged);
        super.onStop();
    }

    private boolean current(View screen) { return isAdded() && getView() == screen; }

    private void reload() {
        View screen = getView();
        if (screen == null) return;
        long generation = ++loadGeneration;
        loading = true;
        loadFailed = false;
        applyFilter();
        repository.execute(() -> {
            try {
                List<ScanReport> result = repository.getHistory();
                main.post(() -> {
                    if (!current(screen) || generation != loadGeneration) return;
                    loading = false;
                    reports = result;
                    applyFilter();
                });
            } catch (RuntimeException e) {
                main.post(() -> {
                    if (!current(screen) || generation != loadGeneration) return;
                    loading = false;
                    loadFailed = true;
                    applyFilter();
                    Toast.makeText(requireContext(), R.string.ss_history_error, Toast.LENGTH_SHORT).show();
                });
            }
        });
    }

    private void applyFilter() {
        if (adapter == null || searchInput == null) return;
        String query = searchInput.getText().toString().trim().toLowerCase(Locale.ROOT);
        List<ScanReport> filtered = new ArrayList<>();
        RiskAnalyzer risk = new RiskAnalyzer();
        for (ScanReport report : reports) {
            boolean flagged = risk.isHighRisk(report) || risk.isSuspicious(report);
            OnlineStatus online = report.getOnlineStatus();
            boolean clear = !flagged && !risk.isInvalidUrl(report)
                    && report.getOfflineStatus() == OfflineStatus.NO_INDICATOR_DETECTED
                    && (online == OnlineStatus.NO_KNOWN_THREAT || online == OnlineStatus.NOT_REQUESTED);
            if (selectedFilter == 1 && !flagged) continue;
            if (selectedFilter == 2 && !clear) continue;
            if (!query.isEmpty() && !matches(report.getDisplayUrl(), query)
                    && !matches(report.getHostname(), query) && !matches(report.getRegisteredDomain(), query)) continue;
            filtered.add(report);
        }
        adapter.submitList(filtered);
        emptyTitle.setText(loading ? R.string.ss_history_loading : loadFailed ? R.string.ss_history_error
                : reports.isEmpty() ? R.string.ss_history_none : R.string.ss_history_no_match);
        emptyDescription.setText(loading ? R.string.ss_history_loading_desc
                : loadFailed ? R.string.ss_history_error_desc
                : reports.isEmpty() ? R.string.ss_history_none_desc : R.string.ss_history_no_match_desc);
        View screen = getView();
        if (screen != null) screen.findViewById(R.id.btn_history_delete).setEnabled(!loading && !loadFailed && !deleting && !reports.isEmpty());
    }

    private static boolean matches(String value, String query) {
        return value != null && value.toLowerCase(Locale.ROOT).contains(query);
    }

    private void chooseFilter() {
        if (dialog != null) dialog.dismiss();
        String[] options = {getString(R.string.ss_history_filter_all), getString(R.string.ss_history_filter_suspicious), getString(R.string.ss_history_filter_clear)};
        dialog = new AlertDialog.Builder(requireContext()).setTitle(R.string.ss_filter)
                .setSingleChoiceItems(options, selectedFilter, (d, which) -> {
                    selectedFilter = which;
                    applyFilter();
                    d.dismiss();
                }).setNegativeButton(R.string.ss_cancel, null).show();
    }

    private void showDetail(ScanReport report) {
        StringBuilder body = new StringBuilder();
        if (report.getDisplayUrl() != null) body.append(report.getDisplayUrl()).append("\n\n");
        body.append(HistoryAdapter.statusText(requireContext(), report)).append("\n")
                .append(HistoryAdapter.onlineText(requireContext(), report)).append("\n\n")
                .append(AnalysisText.advice(report.getOfflineStatus(), report.getOnlineStatus())).append("\n\n")
                .append(HistoryAdapter.formatTime(report.getCreatedAt())).append("\n")
                .append(getString(R.string.ss_history_source, source(report))).append("\n\n")
                .append(AnalysisText.details(report.getHostname(), null, report.getRegisteredDomain(), report.getFindings()));
        body.append("\n\n").append(HistoryAdapter.syncText(requireContext(),report));
        body.append("\n\n").append(getString(R.string.ss_history_privacy));
        if (dialog != null) dialog.dismiss();
        dialog = new AlertDialog.Builder(requireContext()).setTitle(R.string.ss_history_detail).setMessage(body.toString())
                .setPositiveButton(R.string.ss_close, null)
                .setNegativeButton(R.string.ss_sync_one, (d,w) -> confirmSync(report.getReportId()))
                .setNeutralButton(R.string.ss_history_delete_one, (d,w) -> confirmDelete(report.getReportId())).show();
    }

    private void confirmSync(String id) {
        String uid = repository.currentUid();
        if (uid == null || !repository.isSyncEnabled()) {
            Toast.makeText(requireContext(),R.string.ss_sync_need_account,Toast.LENGTH_LONG).show(); return;
        }
        if (dialog != null) dialog.dismiss();
        dialog = new AlertDialog.Builder(requireContext()).setTitle(R.string.ss_sync_one)
                .setMessage(R.string.ss_sync_one_confirm).setNegativeButton(R.string.ss_cancel,null)
                .setPositiveButton(R.string.ss_continue,(d,w) -> repository.execute(() -> {
                    try { if (!uid.equals(repository.currentUid())) throw new IllegalStateException(); repository.syncSelected(id); }
                    catch (RuntimeException e) { main.post(() -> { if (isAdded()) Toast.makeText(requireContext(),R.string.ss_sync_error,Toast.LENGTH_LONG).show(); }); }
                })).show();
    }

    private String source(ScanReport report) {
        switch (report.getInputSource()) {
            case CAMERA: return getString(R.string.ss_history_source_camera);
            case IMAGE: return getString(R.string.ss_history_source_image);
            case SHARE: return getString(R.string.ss_history_source_share);
            default: return getString(R.string.ss_history_source_text);
        }
    }

    private void confirmDelete(String reportId) {
        if (loading || deleting) return;
        if (dialog != null) dialog.dismiss();
        dialog = new AlertDialog.Builder(requireContext())
                .setTitle(reportId == null ? R.string.ss_delete_all : R.string.ss_history_delete_one)
                .setMessage(reportId == null ? R.string.ss_history_confirm_all : R.string.ss_history_confirm_one)
                .setNegativeButton(R.string.ss_cancel, null)
                .setPositiveButton(R.string.ss_delete_confirm, (d,w) -> delete(reportId)).show();
    }

    private void delete(String reportId) {
        View screen = getView();
        if (screen == null || deleting) return;
        deleting = true;
        applyFilter();
        repository.execute(() -> {
            try {
                if (reportId == null) repository.deleteAll();
                else repository.delete(reportId);
                main.post(() -> {
                    if (!current(screen)) return;
                    deleting = false;
                    Toast.makeText(requireContext(), reportId == null ? R.string.ss_history_deleted_all : R.string.ss_history_deleted, Toast.LENGTH_SHORT).show();
                    applyFilter();
                });
            } catch (RuntimeException e) {
                main.post(() -> {
                    if (!current(screen)) return;
                    deleting = false;
                    applyFilter();
                    Toast.makeText(requireContext(), R.string.ss_history_delete_error, Toast.LENGTH_SHORT).show();
                });
            }
        });
    }

    @Override public void onDestroyView() {
        ++loadGeneration;
        if (repository != null) repository.removeHistoryListener(historyChanged);
        if (dialog != null) dialog.dismiss();
        dialog = null;
        adapter = null;
        searchInput = null;
        emptyTitle = null;
        emptyDescription = null;
        reports = Collections.emptyList();
        super.onDestroyView();
    }
}
