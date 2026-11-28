package com.team.safescan.domain.analysis;

import com.team.safescan.domain.model.Finding;
import com.team.safescan.domain.model.OfflineAnalysisResult;
import com.team.safescan.domain.model.OfflineStatus;
import com.team.safescan.domain.model.OnlineAnalysisResult;
import com.team.safescan.domain.model.OnlineStatus;
import com.team.safescan.domain.model.RdapResult;
import com.team.safescan.domain.model.ScanReport;
import com.team.safescan.util.TimeProvider;

import java.text.ParseException;
import java.text.SimpleDateFormat;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.Date;
import java.util.List;
import java.util.Locale;
import java.util.TimeZone;

/**
 * Bộ phân tích mức độ nghi vấn, sắp xếp mức độ bằng chứng, tạo khuyến nghị tiếng Việt
 * và diễn giải trạng thái kiểm tra trực tuyến.
 */
public class RiskAnalyzer {

    public static final int YOUNG_DOMAIN_THRESHOLD_DAYS = 30;

    public static final String RDAP_NOT_CHECKED = "NOT_CHECKED";
    public static final String RDAP_AVAILABLE = "AVAILABLE";
    public static final String RDAP_UNSUPPORTED_TLD = "UNSUPPORTED_TLD";
    public static final String RDAP_ERROR = "ERROR";

    private final TimeProvider timeProvider;

    public RiskAnalyzer() {
        this(new TimeProvider());
    }

    public RiskAnalyzer(TimeProvider timeProvider) {
        this.timeProvider = timeProvider != null ? timeProvider : new TimeProvider();
    }

    public static boolean isHighSeverity(String severity) {
        if (severity == null) {
            return false;
        }
        String upper = severity.trim().toUpperCase(Locale.ROOT);
        return "HIGH".equals(upper) || upper.startsWith("HIGH_") || "CRITICAL".equals(upper);
    }

    public static boolean isMediumSeverity(String severity) {
        if (severity == null) {
            return false;
        }
        String upper = severity.trim().toUpperCase(Locale.ROOT);
        return "MEDIUM".equals(upper) || upper.startsWith("MEDIUM_");
    }

    public static boolean isLowSeverity(String severity) {
        if (severity == null) {
            return false;
        }
        String upper = severity.trim().toUpperCase(Locale.ROOT);
        return "LOW".equals(upper) || upper.startsWith("LOW_");
    }

    public static boolean isInfoSeverity(String severity) {
        if (severity == null) {
            return false;
        }
        String upper = severity.trim().toUpperCase(Locale.ROOT);
        return "INFO".equals(upper) || upper.startsWith("INFO_");
    }

    public OfflineStatus classifyOffline(OfflineAnalysisResult result) {
        if (result == null || result.getOfflineStatus() == OfflineStatus.INVALID_URL) {
            return OfflineStatus.INVALID_URL;
        }
        if (result.getFindings() != null && !result.getFindings().isEmpty()) {
            return OfflineStatus.SUSPICIOUS_INDICATORS_FOUND;
        }
        return result.getOfflineStatus() != null
                ? result.getOfflineStatus()
                : OfflineStatus.NO_INDICATOR_DETECTED;
    }

    public List<Finding> prioritizeFindings(List<Finding> findings) {
        if (findings == null || findings.isEmpty()) {
            return Collections.emptyList();
        }
        List<Finding> copy = new ArrayList<>();
        for (Finding f : findings) {
            if (f != null) {
                copy.add(f);
            }
        }
        Collections.sort(copy, new Comparator<Finding>() {
            @Override
            public int compare(Finding a, Finding b) {
                return Integer.compare(
                        severityRank(a.getSeverity()),
                        severityRank(b.getSeverity())
                );
            }
        });
        return Collections.unmodifiableList(copy);
    }

    public String recommend(OfflineAnalysisResult offline, OnlineAnalysisResult online) {
        OfflineStatus offStatus = classifyOffline(offline);
        OnlineStatus onStatus = online != null && online.getStatus() != null
                ? online.getStatus()
                : OnlineStatus.NOT_REQUESTED;
        List<Finding> findings = offline != null && offline.getFindings() != null
                ? offline.getFindings()
                : Collections.<Finding>emptyList();
        return recommend(offStatus, onStatus, findings, online);
    }

    public String recommendForReport(ScanReport report) {
        if (report == null) {
            return "";
        }
        return recommend(
                report.getOfflineStatus(),
                report.getOnlineStatus(),
                report.getFindings(),
                report.getOnlineResult()
        );
    }

    private String recommend(OfflineStatus offStatus,
                             OnlineStatus onStatus,
                             List<Finding> findings,
                             OnlineAnalysisResult online) {
        boolean hasHighFinding = false;
        boolean hasShortened = false;
        String officialBrand = "";
        if (findings != null) {
            for (Finding f : findings) {
                if (f == null) {
                    continue;
                }
                if (isHighSeverity(f.getSeverity())) {
                    hasHighFinding = true;
                }
                if (safe(f.getRuleCode()).toUpperCase(Locale.ROOT).contains("SHORT")) {
                    hasShortened = true;
                }
                String compared = safe(f.getComparedTo());
                if (officialBrand.isEmpty() && !compared.isEmpty()) {
                    officialBrand = compared;
                }
            }
        }

        int domainAgeDays = (online != null && online.getRdapResult() != null)
                ? calculateDomainAgeDays(online.getRdapResult().getRegisteredAt(), timeProvider.nowIso())
                : -1;
        boolean hasYoungDomain = domainAgeDays >= 0 && domainAgeDays <= YOUNG_DOMAIN_THRESHOLD_DAYS;

        List<String> lines = new ArrayList<>();

        if (onStatus == OnlineStatus.THREAT_FOUND) {
            lines.add("Không mở đường dẫn này và tuyệt đối không nhập mật khẩu, mã OTP, số thẻ hay thông tin cá nhân.");
            if (!officialBrand.isEmpty()) {
                lines.add("Hãy tự mở ứng dụng chính thức hoặc tự nhập địa chỉ chính chủ (" + officialBrand + ") thay vì dùng đường dẫn này.");
            } else {
                lines.add("Truy cập trực tiếp ứng dụng hoặc trang web chính thức bằng cách tự nhập địa chỉ.");
            }
            lines.add("Bạn có thể chia sẻ báo cáo này để cảnh báo người thân nếu đường dẫn được gửi qua tin nhắn.");
        } else if (offStatus == OfflineStatus.INVALID_URL) {
            lines.add("Đường dẫn không đúng định dạng trang web hợp lệ; hãy kiểm tra lại hoặc quét mã QR khác.");
        } else if (offStatus == OfflineStatus.SUSPICIOUS_INDICATORS_FOUND || hasHighFinding || hasYoungDomain) {
            if (hasHighFinding) {
                lines.add("Không nhập mật khẩu, mã OTP hoặc thông tin thanh toán. Hãy kiểm tra địa chỉ qua nguồn chính thức hoặc bật kiểm tra trực tuyến để xác minh thêm.");
                if (!officialBrand.isEmpty()) {
                    lines.add("Nên tự mở ứng dụng chính thức hoặc tự nhập địa chỉ chính chủ (" + officialBrand + ").");
                }
            } else {
                lines.add("Khoan truy cập vội; hãy kiểm tra kỹ tên miền chính và nguồn gửi đường dẫn.");
            }
            if (hasShortened) {
                lines.add("Đường dẫn sử dụng dịch vụ rút gọn nên chưa lộ trang đích cuối cùng. Tránh đăng nhập nếu không rõ nguồn gửi.");
            }
            if (hasYoungDomain) {
                lines.add("Tên miền mới được đăng ký (" + domainAgeDays + " ngày) — hãy xác minh lại qua kênh chính thức trước khi giao dịch.");
            }
            lines.add("Dùng tính năng 'So sánh URL' để đối chiếu từng ký tự với địa chỉ chính chủ.");
        } else if (onStatus == OnlineStatus.NO_KNOWN_THREAT) {
            lines.add("Kết quả này không bảo đảm đường dẫn an toàn tuyệt đối; vẫn kiểm tra nguồn gửi và xem mã QR có bị dán đè hay không.");
            lines.add("Luôn đối chiếu đúng tên người nhận và số tiền trước khi xác nhận chuyển khoản.");
        } else {
            lines.add("Kết quả này không bảo đảm đường dẫn an toàn. Hãy kiểm tra nguồn gửi trước khi nhập thông tin cá nhân.");
            if (onStatus == OnlineStatus.OFFLINE) {
                lines.add("Kết nối Internet và kiểm tra lại nếu bạn muốn đối chiếu thêm dữ liệu trực tuyến.");
            } else if (onStatus == OnlineStatus.TIMEOUT || onStatus == OnlineStatus.API_ERROR) {
                lines.add("Kiểm tra trực tuyến đang gián đoạn tạm thời. Bạn có thể thử lại sau hoặc tự truy cập trang chính thức.");
            } else if (onStatus == OnlineStatus.IN_PROGRESS) {
                lines.add("Quá trình kiểm tra trực tuyến đang chạy; hãy chờ kết quả đầy đủ trước khi mở đường dẫn lạ.");
            } else {
                lines.add("Bạn có thể bật kiểm tra trực tuyến ở lần quét tới để đối chiếu thêm.");
            }
        }

        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < lines.size(); i++) {
            if (i > 0) {
                sb.append('\n');
            }
            sb.append("• ").append(lines.get(i));
        }
        return sb.toString();
    }

    public String onlineMessage(OnlineAnalysisResult result) {
        if (result == null || result.getStatus() == null) {
            return "Chưa thực hiện kiểm tra trực tuyến ở lần quét này; kết quả hiện dựa trên phân tích tên miền ngoại tuyến.";
        }

        String rdapText = summarizeRdap(result.getRdapResult(), timeProvider.nowIso());
        String provider = !safe(result.getProvider()).isEmpty()
                ? result.getProvider().trim()
                : "Google Safe Browsing";

        String base;
        switch (result.getStatus()) {
            case THREAT_FOUND:
                String threats = translateThreatTypes(result.getThreatTypes());
                base = "Hệ thống " + provider + " đã phát hiện nguy cơ cho đường dẫn này"
                        + (!threats.isEmpty() ? ": " + threats + "." : ".");
                break;
            case NO_KNOWN_THREAT:
                base = "Chưa phát hiện nguy cơ đã biết khi đối chiếu với " + provider + ". "
                        + "Lưu ý: các trang lừa đảo mới tạo có thể chưa kịp cập nhật lên hệ thống.";
                break;
            case OFFLINE:
                base = "Không có kết nối mạng để kiểm tra trực tuyến.";
                break;
            case TIMEOUT:
                base = "Kiểm tra trực tuyến mất quá nhiều thời gian. Bạn có thể thử lại sau.";
                break;
            case API_ERROR:
                base = "Không thể kiểm tra trực tuyến lúc này. Bạn có thể thử lại sau.";
                break;
            case IN_PROGRESS:
                base = "Đang gửi yêu cầu kiểm tra trực tuyến và chờ phản hồi.";
                break;
            case NOT_REQUESTED:
            default:
                base = "Chưa kiểm tra trực tuyến ở lần quét này; kết quả hiện dựa trên phân tích tên miền ngoại tuyến.";
                break;
        }

        return rdapText.isEmpty() ? base : base + "\n" + rdapText;
    }

    public String summarizeRdap(RdapResult rdap, String referenceIso) {
        if (rdap == null) {
            return "";
        }
        String status = safe(rdap.getStatus());
        if (status.isEmpty() || RDAP_NOT_CHECKED.equalsIgnoreCase(status)) {
            return "";
        }
        if (RDAP_AVAILABLE.equalsIgnoreCase(status)) {
            StringBuilder sb = new StringBuilder("Thông tin đăng ký tên miền: ");
            boolean hasPart = false;
            if (!safe(rdap.getRegistrar()).isEmpty()) {
                sb.append("Nhà đăng ký ").append(rdap.getRegistrar());
                hasPart = true;
            }
            if (!safe(rdap.getRegisteredAt()).isEmpty()) {
                if (hasPart) {
                    sb.append(" • ");
                }
                sb.append("Ngày tạo ").append(rdap.getRegisteredAt());
                hasPart = true;
            }
            int ageDays = calculateDomainAgeDays(rdap.getRegisteredAt(), referenceIso);
            if (ageDays >= 0) {
                if (hasPart) {
                    sb.append(" • ");
                }
                sb.append("Tuổi tên miền ").append(ageDays).append(" ngày");
                if (ageDays <= YOUNG_DOMAIN_THRESHOLD_DAYS) {
                    sb.append(" (Mới tạo — cần cảnh giác)");
                }
                hasPart = true;
            }
            return hasPart ? sb.toString() : "Đã lấy được thông tin đăng ký tên miền.";
        }
        if (RDAP_UNSUPPORTED_TLD.equalsIgnoreCase(status)) {
            return "Đuôi tên miền này hiện chưa hỗ trợ tra cứu ngày đăng ký công khai.";
        }
        if (RDAP_ERROR.equalsIgnoreCase(status)) {
            return "Không tra cứu được thông tin đăng ký tên miền tại thời điểm kiểm tra.";
        }
        return "";
    }

    public int calculateDomainAgeDays(String registeredAtIso, String referenceIso) {
        if (registeredAtIso == null || registeredAtIso.trim().isEmpty()) {
            return -1;
        }
        Date regDate = parseIsoDate(registeredAtIso.trim());
        Date refDate = (referenceIso != null && !referenceIso.trim().isEmpty())
                ? parseIsoDate(referenceIso.trim())
                : new Date();
        if (regDate == null || refDate == null) {
            return -1;
        }
        long diffMillis = refDate.getTime() - regDate.getTime();
        if (diffMillis < 0) {
            return 0;
        }
        return (int) (diffMillis / (1000L * 60L * 60L * 24L));
    }

    public String translateThreatTypes(List<String> threatTypes) {
        if (threatTypes == null || threatTypes.isEmpty()) {
            return "";
        }
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < threatTypes.size(); i++) {
            String raw = threatTypes.get(i);
            if (raw == null || raw.trim().isEmpty()) {
                continue;
            }
            if (sb.length() > 0) {
                sb.append(", ");
            }
            String upper = raw.trim().toUpperCase(Locale.ROOT);
            if (upper.contains("SOCIAL_ENGINEERING") || upper.contains("PHISHING")) {
                sb.append("Giả mạo / Lừa đảo");
            } else if (upper.contains("MALWARE")) {
                sb.append("Phát tán mã độc");
            } else if (upper.contains("UNWANTED")) {
                sb.append("Phần mềm không mong muốn");
            } else if (upper.contains("POTENTIALLY_HARMFUL")) {
                sb.append("Ứng dụng có nguy cơ gây hại");
            } else {
                sb.append(raw.trim());
            }
        }
        return sb.toString();
    }

    public boolean isHighRisk(ScanReport report) {
        if (report == null) {
            return false;
        }
        return report.getOnlineStatus() == OnlineStatus.THREAT_FOUND;
    }

    public boolean isInvalidUrl(ScanReport report) {
        if (report == null) {
            return false;
        }
        return report.getOfflineStatus() == OfflineStatus.INVALID_URL;
    }

    public boolean isSuspicious(ScanReport report) {
        if (report == null || isHighRisk(report) || isInvalidUrl(report)) {
            return false;
        }
        if (report.getOfflineStatus() == OfflineStatus.SUSPICIOUS_INDICATORS_FOUND
                || (report.getFindings() != null && !report.getFindings().isEmpty())) {
            return true;
        }
        OnlineAnalysisResult online = report.getOnlineResult();
        if (online != null && online.getRdapResult() != null) {
            String refIso = !safe(report.getCreatedAt()).isEmpty()
                    ? report.getCreatedAt()
                    : timeProvider.nowIso();
            int ageDays = calculateDomainAgeDays(
                    online.getRdapResult().getRegisteredAt(),
                    refIso
            );
            return ageDays >= 0 && ageDays <= YOUNG_DOMAIN_THRESHOLD_DAYS;
        }
        return false;
    }

    private static int severityRank(String severity) {
        if (isHighSeverity(severity)) {
            return 0;
        }
        if (isMediumSeverity(severity)) {
            return 1;
        }
        if (isLowSeverity(severity)) {
            return 2;
        }
        return 3;
    }

    private static Date parseIsoDate(String raw) {
        try {
            return Date.from(Instant.parse(raw));
        } catch (DateTimeParseException ignored) {
            // Fall back to date-only or non-offset formats
        }
        String[] patterns = new String[]{
                "yyyy-MM-dd'T'HH:mm:ss'Z'",
                "yyyy-MM-dd'T'HH:mm:ss",
                "yyyy-MM-dd"
        };
        for (String pattern : patterns) {
            try {
                SimpleDateFormat sdf = new SimpleDateFormat(pattern, Locale.US);
                sdf.setTimeZone(TimeZone.getTimeZone("UTC"));
                sdf.setLenient(false);
                return sdf.parse(raw);
            } catch (ParseException ignored) {
                // Thử định dạng kế tiếp
            }
        }
        return null;
    }

    private static String safe(String s) {
        return s == null ? "" : s;
    }
}
