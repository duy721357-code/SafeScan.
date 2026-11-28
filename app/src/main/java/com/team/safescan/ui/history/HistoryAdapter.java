package com.team.safescan.ui.history;

import android.content.Context;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import android.widget.BaseAdapter;
import android.widget.TextView;
import androidx.core.content.ContextCompat;
import com.team.safescan.R;
import com.team.safescan.data.repository.ScanRepository;
import com.team.safescan.ui.AnalysisText;
import com.team.safescan.domain.model.ScanReport;
import com.team.safescan.domain.analysis.ReportBuilder;
import com.team.safescan.domain.analysis.RiskAnalyzer;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

public final class HistoryAdapter extends BaseAdapter {
    private static final RiskAnalyzer RISK = new RiskAnalyzer();
    private static final ReportBuilder REPORTS = new ReportBuilder();
    private final Context context;
    private final LayoutInflater inflater;
    private final List<ScanReport> reports = new ArrayList<>();

    public HistoryAdapter(Context context) {
        this.context = context;
        inflater = LayoutInflater.from(context);
    }
    public void submitList(List<ScanReport> list) {
        reports.clear();
        reports.addAll(list);
        notifyDataSetChanged();
    }
    @Override public int getCount() { return reports.size(); }
    @Override public ScanReport getItem(int position) { return reports.get(position); }
    @Override public long getItemId(int position) { return position; }

    @Override public View getView(int position, View convertView, ViewGroup parent) {
        View row = convertView == null ? inflater.inflate(R.layout.item_history, parent, false) : convertView;
        ScanReport report = getItem(position);
        TextView url = row.findViewById(R.id.history_item_url);
        TextView status = row.findViewById(R.id.history_item_status);
        TextView info = row.findViewById(R.id.history_item_info);
        url.setText(report.getDisplayUrl() == null ? report.getHostname() : report.getDisplayUrl());
        status.setText(statusText(context, report));
        status.setTextColor(ContextCompat.getColor(context,
                RISK.isHighRisk(report) ? R.color.ss_danger
                        : RISK.isSuspicious(report) ? R.color.report_warning_text : R.color.ss_muted));
        info.setText(formatTime(report.getCreatedAt()) + " · " + onlineText(context, report) + "\n" + syncText(context,report));
        return row;
    }

    static String syncText(Context context, ScanReport report) {
        ScanRepository repo = ScanRepository.getInstance(context);
        if (repo.syncedForCurrentUser(report)) return context.getString(R.string.ss_synced);
        if (repo.pendingForCurrentUser(report)) return context.getString(R.string.ss_sync_pending);
        if (repo.failedForCurrentUser(report)) return context.getString(R.string.report_status_sync_error);
        return context.getString(R.string.ss_history_local);
    }
    static String statusText(Context context, ScanReport report) {
        return REPORTS.buildHeadline(report);
    }
    static String onlineText(Context context, ScanReport report) {
        return AnalysisText.onlineStatus(report.getOnlineStatus());
    }
    static String formatTime(String time) {
        if (time == null) return "";
        return DateTimeFormatter.ofPattern("dd/MM/yyyy HH:mm:ss", Locale.ROOT)
                .withZone(ZoneId.systemDefault()).format(Instant.parse(time));
    }
}
