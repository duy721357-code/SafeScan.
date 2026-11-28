package com.team.safescan.ui;

import com.team.safescan.domain.model.Finding;
import com.team.safescan.domain.model.OfflineStatus;
import com.team.safescan.domain.model.OnlineStatus;
import java.util.List;

/** User-facing wording shared by the scanner and saved results. */
public final class AnalysisText {
    private AnalysisText() { }

    public static String status(OfflineStatus offline, OnlineStatus online) {
        if (online == OnlineStatus.THREAT_FOUND) return "Đường dẫn nguy hiểm";
        if (offline == OfflineStatus.INVALID_URL) return "Đường dẫn không hợp lệ";
        if (offline == OfflineStatus.SUSPICIOUS_INDICATORS_FOUND) return "Đường dẫn đáng ngờ";
        if (online == OnlineStatus.IN_PROGRESS) return "Đang kiểm tra trực tuyến…";
        if (online == OnlineStatus.OFFLINE || online == OnlineStatus.TIMEOUT || online == OnlineStatus.API_ERROR)
            return "Chưa thể xác minh đầy đủ";
        return "Chưa phát hiện dấu hiệu đáng ngờ";
    }

    public static String onlineStatus(OnlineStatus online) {
        switch (online) {
            case THREAT_FOUND: return "Đã phát hiện nguy cơ khi kiểm tra trực tuyến.";
            case NO_KNOWN_THREAT: return "Chưa phát hiện nguy cơ đã biết khi kiểm tra trực tuyến.";
            case NOT_REQUESTED: return "Chưa kiểm tra trực tuyến.";
            case IN_PROGRESS: return "Đang kiểm tra trực tuyến…";
            case OFFLINE: return "Không có kết nối mạng để kiểm tra trực tuyến.";
            case TIMEOUT: return "Kiểm tra trực tuyến mất quá nhiều thời gian. Bạn có thể thử lại.";
            case API_ERROR: return "Không thể kiểm tra trực tuyến. Bạn có thể thử lại sau.";
            default: return "Chưa có kết quả kiểm tra trực tuyến.";
        }
    }

    public static String advice(OfflineStatus offline, OnlineStatus online) {
        if (online == OnlineStatus.THREAT_FOUND)
            return "Không mở đường dẫn hoặc nhập thông tin cá nhân. Hãy truy cập dịch vụ từ ứng dụng hoặc trang chính thức.";
        if (offline == OfflineStatus.INVALID_URL)
            return "Hãy kiểm tra lại đường dẫn hoặc quét mã QR khác.";
        if (offline == OfflineStatus.SUSPICIOUS_INDICATORS_FOUND)
            return "Không nhập mật khẩu, mã OTP hoặc thông tin thanh toán. Hãy kiểm tra địa chỉ qua nguồn chính thức trước khi truy cập.";
        return "Kết quả này không bảo đảm đường dẫn an toàn. Hãy kiểm tra nguồn gửi trước khi nhập thông tin cá nhân.";
    }

    public static String finding(Finding f) {
        String brand = f.getComparedTo();
        String target = brand == null || brand.isEmpty() ? "địa chỉ quen thuộc" : brand;
        switch (f.getRuleCode() == null ? "" : f.getRuleCode()) {
            case "USERINFO_HOST":
                return "Phần đứng trước dấu @ có thể khiến bạn nhầm địa chỉ. Website thực tế được xác định bởi tên máy chủ phía sau dấu @.";
            case "UNICODE_CONFUSABLE":
                return (f.getCharacter() == null ? "Tên miền chứa ký tự" : "Ký tự ‘" + f.getCharacter() + "’")
                        + " trông giống ký tự trong " + target + " nhưng thực chất là ký tự khác. Bạn có thể bị dẫn đến một website khác.";
            case "LOOKALIKE_DIGIT":
                return (f.getCharacter() == null ? "Một chữ số" : "Số ‘" + f.getCharacter() + "’")
                        + " trông giống chữ cái trong " + target + ". Địa chỉ này có thể khiến bạn nhầm với website chính thức.";
            case "LOOKALIKE_TYPO":
                return "Địa chỉ gần giống " + target + " nhưng có ký tự khác. Hãy kiểm tra từng chữ trước khi truy cập.";
            case "MISLEADING_SUBDOMAIN":
                return "Địa chỉ chứa tên " + target + " nhưng tên miền thực tế khác. Việc xuất hiện tên thương hiệu không chứng minh website thuộc thương hiệu đó.";
            default:
                return "Địa chỉ có đặc điểm bất thường cần kiểm tra thêm.";
        }
    }

    public static String details(String host, String ascii, String domain, List<Finding> findings) {
        StringBuilder out = new StringBuilder("Chi tiết phân tích");
        if (host != null && !host.isEmpty()) out.append("\nĐịa chỉ máy chủ: ").append(host);
        if (domain != null && !domain.isEmpty()) out.append("\nTên miền chính: ").append(domain);
        if (ascii != null && !ascii.equals(host))
            out.append("\nDạng tên miền dùng trong hệ thống (ký tự quốc tế được chuyển thành chữ và số): ").append(ascii);
        for (Finding f : findings) {
            out.append("\n\n• ").append(finding(f));
            if (f.getCodePoint() != null)
                out.append("\nMã ký tự (mã định danh của ký tự): ").append(f.getCodePoint());
        }
        return out.toString();
    }
}
