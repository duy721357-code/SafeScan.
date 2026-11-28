package com.team.safescan.domain.analysis;

import com.team.safescan.domain.model.Finding;
import com.team.safescan.domain.model.InputSource;
import com.team.safescan.domain.model.OfflineAnalysisResult;
import com.team.safescan.domain.model.OfflineStatus;
import com.team.safescan.domain.model.OnlineAnalysisResult;
import com.team.safescan.domain.model.OnlineStatus;
import com.team.safescan.domain.model.ScanReport;
import com.team.safescan.domain.model.ScanRequest;
import com.team.safescan.domain.model.SyncStatus;
import com.team.safescan.util.TimeProvider;
import com.team.safescan.util.UrlRedactor;

import java.util.Collections;
import java.util.List;
import java.util.UUID;

/**
 * Tổng hợp ScanRequest, OfflineAnalysisResult và OnlineAnalysisResult thành ScanReport hoàn chỉnh.
 */
public class ReportBuilder {

    private final RiskAnalyzer riskAnalyzer;
    private final TimeProvider timeProvider;

    public ReportBuilder() {
        this(new RiskAnalyzer(), new TimeProvider());
    }

    public ReportBuilder(RiskAnalyzer riskAnalyzer, TimeProvider timeProvider) {
        this.timeProvider = timeProvider != null ? timeProvider : new TimeProvider();
        this.riskAnalyzer = riskAnalyzer != null ? riskAnalyzer : new RiskAnalyzer(this.timeProvider);
    }

    public ScanReport buildReport(ScanRequest request,
                                  OfflineAnalysisResult offlineInput,
                                  OnlineAnalysisResult onlineInput) {
        String reqId = request != null && !safe(request.getRequestId()).isEmpty()
                ? request.getRequestId()
                : (offlineInput != null && !safe(offlineInput.getRequestId()).isEmpty()
                        ? offlineInput.getRequestId()
                        : UUID.randomUUID().toString());

        OfflineAnalysisResult offline = offlineInput != null
                ? offlineInput
                : new OfflineAnalysisResult(
                        reqId,
                        null,
                        null,
                        null,
                        Collections.<Finding>emptyList(),
                        "",
                        OfflineStatus.INVALID_URL
                );

        OnlineAnalysisResult online = onlineInput != null
                ? onlineInput
                : OnlineAnalysisResult.notRequested(reqId);

        OfflineStatus offlineStatus = riskAnalyzer.classifyOffline(offline);
        List<Finding> prioritizedFindings = riskAnalyzer.prioritizeFindings(offline.getFindings());
        String recommendation = riskAnalyzer.recommend(offline, online);

        String rawUrl = request != null && !safe(request.getRawInput()).isEmpty()
                ? request.getRawInput()
                : "";
        String displayUrl = !rawUrl.isEmpty() ? UrlRedactor.redact(rawUrl) : null;
        if (displayUrl == null && !safe(offline.getHostname()).isEmpty()) {
            String safeHost = UrlRedactor.safeHost(offline.getHostname());
            if (safeHost != null) {
                displayUrl = safeHost;
            }
        }

        String hostname = !safe(offline.getHostname()).isEmpty()
                ? offline.getHostname()
                : offline.getRegisteredDomain();
        String registeredDomain = !safe(offline.getRegisteredDomain()).isEmpty()
                ? offline.getRegisteredDomain()
                : hostname;

        String createdAt = (request != null && !safe(request.getSubmittedAt()).isEmpty())
                ? request.getSubmittedAt()
                : timeProvider.nowIso();
        String nowIso = timeProvider.nowIso();
        InputSource source = request != null && request.getInputSource() != null
                ? request.getInputSource()
                : InputSource.TEXT;

        return new ScanReport(
                reqId,
                createdAt,
                displayUrl,
                hostname,
                registeredDomain,
                offlineStatus,
                online.getStatus(),
                prioritizedFindings,
                recommendation,
                SyncStatus.LOCAL,
                source,
                nowIso,
                online
        );
    }

    public String buildHeadline(ScanReport report) {
        if (report == null) {
            return "Không có dữ liệu báo cáo";
        }
        if (riskAnalyzer.isHighRisk(report)) {
            return "Đường dẫn nguy hiểm";
        }
        if (riskAnalyzer.isInvalidUrl(report)) {
            return "Đường dẫn không hợp lệ";
        }
        if (riskAnalyzer.isSuspicious(report)) {
            return "Đường dẫn đáng ngờ";
        }
        if (report.getOnlineStatus() == OnlineStatus.NO_KNOWN_THREAT) {
            return "Chưa phát hiện dấu hiệu đáng ngờ";
        }
        if (report.getOnlineStatus() == OnlineStatus.OFFLINE
                || report.getOnlineStatus() == OnlineStatus.TIMEOUT
                || report.getOnlineStatus() == OnlineStatus.API_ERROR) {
            return "Chưa thể xác minh đầy đủ";
        }
        return "Chưa phát hiện dấu hiệu đáng ngờ (Ngoại tuyến)";
    }

    public String buildSummary(ScanReport report) {
        if (report == null) {
            return "";
        }
        String domain = !safe(report.getRegisteredDomain()).isEmpty()
                ? report.getRegisteredDomain()
                : (!safe(report.getHostname()).isEmpty() ? report.getHostname() : "(Không xác định)");
        int findingCount = report.getFindings() != null ? report.getFindings().size() : 0;

        if (riskAnalyzer.isHighRisk(report)) {
            if (findingCount > 0) {
                return "Cả kiểm tra trực tuyến và phân tích tên miền đều phát hiện nguy cơ liên quan đến '"
                        + domain + "' (" + findingCount + " dấu hiệu).";
            }
            return "Kiểm tra trực tuyến đã phát hiện mối nguy hiểm cho đường dẫn trỏ về '" + domain + "'.";
        }

        if (riskAnalyzer.isInvalidUrl(report)) {
            return "Nội dung đường dẫn không đúng định dạng trang web HTTP/HTTPS hợp lệ để kiểm tra.";
        }

        if (riskAnalyzer.isSuspicious(report)) {
            if (findingCount > 0) {
                return "Phát hiện " + findingCount + " dấu hiệu đáng ngờ quanh tên miền '" + domain
                        + "'. Hãy kiểm tra kỹ hoặc xác minh trực tuyến trước khi truy cập.";
            }
            return "Tên miền '" + domain + "' mới được đăng ký gần đây. Hãy xác minh kỹ nguồn gửi trước khi truy cập.";
        }

        if (report.getOnlineStatus() == OnlineStatus.NO_KNOWN_THREAT) {
            return "Tên miền '" + domain + "' chưa ghi nhận dấu hiệu giả mạo và chưa có cảnh báo trực tuyến tại thời điểm quét.";
        }

        if (report.getOnlineStatus() == OnlineStatus.OFFLINE) {
            return "Tên miền '" + domain + "' chưa thấy dấu hiệu giả mạo ngoại tuyến, nhưng thiết bị đang không có mạng để kiểm tra trực tuyến.";
        }
        if (report.getOnlineStatus() == OnlineStatus.TIMEOUT || report.getOnlineStatus() == OnlineStatus.API_ERROR) {
            return "Tên miền '" + domain + "' chưa thấy dấu hiệu bất thường ngoại tuyến, nhưng bước kiểm tra trực tuyến bị gián đoạn.";
        }
        if (report.getOnlineStatus() == OnlineStatus.IN_PROGRESS) {
            return "Đang hoàn tất kiểm tra trực tuyến cho tên miền '" + domain + "'.";
        }
        return "Tên miền '" + domain + "' chưa ghi nhận dấu hiệu bất thường khi kiểm tra ngoại tuyến.";
    }

    public String buildShareableText(ScanReport report) {
        if (report == null) {
            return "";
        }
        StringBuilder sb = new StringBuilder();
        sb.append("[SafeScan - Báo cáo kiểm tra đường dẫn]\n");
        if (!safe(report.getCreatedAt()).isEmpty()) {
            sb.append("Thời gian: ").append(report.getCreatedAt()).append("\n");
        }
        sb.append("Đánh giá: ").append(buildHeadline(report)).append("\n");
        sb.append("Tên miền chính: ").append(!safe(report.getRegisteredDomain()).isEmpty()
                ? report.getRegisteredDomain()
                : "(Không xác định)").append("\n");
        if (!safe(report.getHostname()).isEmpty()
                && !report.getHostname().equals(report.getRegisteredDomain())) {
            sb.append("Địa chỉ máy chủ: ").append(report.getHostname()).append("\n");
        }
        if (!safe(report.getDisplayUrl()).isEmpty()) {
            sb.append("Đường dẫn hiển thị: ").append(report.getDisplayUrl()).append("\n");
        }
        sb.append("Tóm tắt: ").append(buildSummary(report)).append("\n\n");

        sb.append("Kiểm tra trực tuyến: ")
                .append(riskAnalyzer.onlineMessage(report.getOnlineResult()))
                .append("\n\n");

        if (report.getFindings() != null && !report.getFindings().isEmpty()) {
            sb.append("Dấu hiệu ghi nhận:\n");
            int idx = 1;
            for (Finding f : report.getFindings()) {
                if (f == null) {
                    continue;
                }
                sb.append(idx++).append(". ").append(safe(f.getMessageVi())).append("\n");
                if (!safe(f.getCodePoint()).isEmpty() || f.getOffsetCodePoints() >= 0 || !safe(f.getComparedTo()).isEmpty()) {
                    sb.append("   - Chi tiết:");
                    if (f.getOffsetCodePoints() >= 0) {
                        sb.append(" vị trí ").append(f.getOffsetCodePoints() + 1);
                    }
                    if (!safe(f.getCodePoint()).isEmpty()) {
                        sb.append(", mã ký tự ").append(f.getCodePoint());
                    }
                    if (!safe(f.getComparedTo()).isEmpty()) {
                        sb.append(", đối chiếu '").append(f.getComparedTo()).append("'");
                    }
                    sb.append("\n");
                }
            }
            sb.append("\n");
        }

        String advice = !safe(report.getRecommendedAction()).isEmpty()
                ? report.getRecommendedAction()
                : riskAnalyzer.recommendForReport(report);
        if (!advice.isEmpty()) {
            sb.append("Khuyến nghị phòng tránh:\n")
                    .append(advice)
                    .append("\n");
        }

        return sb.toString().trim();
    }

    private static String safe(String s) {
        return s == null ? "" : s;
    }
}
