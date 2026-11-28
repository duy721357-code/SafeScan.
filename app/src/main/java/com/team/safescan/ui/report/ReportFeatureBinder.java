package com.team.safescan.ui.report;

import com.team.safescan.data.repository.ReportRepository;
import com.team.safescan.domain.analysis.OfflineAnalyzer;
import com.team.safescan.domain.analysis.ScanCoordinator;

/**
 * Cầu nối nhẹ bên trong F4 giúp ResultActivity, ReportDetailActivity và CompareUrlsActivity
 * nhận ScanCoordinator, ReportRepository (F5) và OfflineAnalyzer (F2) khi khởi tạo ứng dụng,
 * không cần thêm file vào cây thư mục dùng chung [DC].
 */
public final class ReportFeatureBinder {

    private static volatile ScanCoordinator coordinator;
    private static volatile ReportRepository repository;
    private static volatile OfflineAnalyzer offlineAnalyzer;

    private ReportFeatureBinder() {
    }

    public static void bind(ScanCoordinator scanCoordinator,
                            ReportRepository reportRepository,
                            OfflineAnalyzer analyzer) {
        if (scanCoordinator != null) {
            coordinator = scanCoordinator;
        }
        if (reportRepository != null) {
            repository = reportRepository;
        }
        if (analyzer != null) {
            offlineAnalyzer = analyzer;
        }
    }

    public static ScanCoordinator getCoordinator() {
        return coordinator;
    }

    public static ReportRepository getRepository() {
        return repository;
    }

    public static OfflineAnalyzer getOfflineAnalyzer() {
        return offlineAnalyzer;
    }

    public static void clear() {
        coordinator = null;
        repository = null;
        offlineAnalyzer = null;
    }
}
