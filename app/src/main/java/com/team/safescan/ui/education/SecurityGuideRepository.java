package com.team.safescan.ui.education;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Locale;

/**
 * Kho kiến thức hướng dẫn nhận biết từng loại giả mạo QR/URL bằng tiếng Việt.
 * Ánh xạ linh hoạt theo `ruleCode` (từ Finding của F2) cho EducationFragment.showTopic(ruleCode).
 */
public final class SecurityGuideRepository {

    public static final class GuideTopic {
        private final String id;
        private final String title;
        private final String badgeLabel;
        private final String shortSummary;
        private final String mechanism;
        private final String realExample;
        private final String fakeExample;
        private final int fakeHighlightStart;
        private final int fakeHighlightEnd;
        private final List<String> howToSpot;
        private final List<String> howToProtect;
        private final List<String> ruleKeywords;

        public GuideTopic(String id,
                          String title,
                          String badgeLabel,
                          String shortSummary,
                          String mechanism,
                          String realExample,
                          String fakeExample,
                          int fakeHighlightStart,
                          int fakeHighlightEnd,
                          List<String> howToSpot,
                          List<String> howToProtect,
                          List<String> ruleKeywords) {
            this.id = id;
            this.title = title;
            this.badgeLabel = badgeLabel;
            this.shortSummary = shortSummary;
            this.mechanism = mechanism;
            this.realExample = realExample;
            this.fakeExample = fakeExample;
            this.fakeHighlightStart = fakeHighlightStart;
            this.fakeHighlightEnd = fakeHighlightEnd;
            this.howToSpot = Collections.unmodifiableList(new ArrayList<>(howToSpot));
            this.howToProtect = Collections.unmodifiableList(new ArrayList<>(howToProtect));
            this.ruleKeywords = Collections.unmodifiableList(new ArrayList<>(ruleKeywords));
        }

        public String getId() {
            return id;
        }

        public String getTitle() {
            return title;
        }

        public String getBadgeLabel() {
            return badgeLabel;
        }

        public String getShortSummary() {
            return shortSummary;
        }

        public String getMechanism() {
            return mechanism;
        }

        public String getRealExample() {
            return realExample;
        }

        public String getFakeExample() {
            return fakeExample;
        }

        public int getFakeHighlightStart() {
            return fakeHighlightStart;
        }

        public int getFakeHighlightEnd() {
            return fakeHighlightEnd;
        }

        public List<String> getHowToSpot() {
            return howToSpot;
        }

        public List<String> getHowToProtect() {
            return howToProtect;
        }

        public boolean matchesRuleCode(String upperRuleCode) {
            for (String kw : ruleKeywords) {
                if (upperRuleCode.contains(kw)) {
                    return true;
                }
            }
            return false;
        }
    }

    private final List<GuideTopic> topics;

    public SecurityGuideRepository() {
        List<GuideTopic> list = new ArrayList<>();

        // 0. Unicode Homograph & Punycode
        String homographFake = "https://vietcomb\u0430nk.com.vn";
        int homographIdx = homographFake.indexOf('\u0430');
        list.add(new GuideTopic(
                "guide_homograph",
                "Giả mạo bằng ký tự có hình dạng giống nhau",
                "Rủi ro cao",
                "Dùng ký tự thuộc bảng chữ cái khác nhưng có hình dạng giống chữ quen thuộc để tạo tên miền giả.",
                "Trong nhiều phông chữ, ký tự 'а' (Cyrillic, U+0430) hiển thị giống hệt chữ 'a' (Latin, U+0061). "
                        + "Hệ thống tên miền quốc tế chuyển các ký tự này sang Punycode bắt đầu bằng 'xn--'. "
                        + "Mắt thường gần như không thể phân biệt nếu không kiểm tra mã Unicode.",
                "https://vietcombank.com.vn",
                homographFake,
                homographIdx,
                homographIdx + 1,
                Arrays.asList(
                        "Tên miền có các chữ giống nhau về hình dạng nhưng thuộc bảng chữ cái khác nhau.",
                        "Tên miền có dạng bắt đầu bằng 'xn--': đây là cách biểu diễn ký tự quốc tế, không tự nó chứng minh lừa đảo."
                ),
                Arrays.asList(
                        "Xem ký tự được đánh dấu và tên miền chính trong báo cáo kiểm tra.",
                        "Đưa hai URL vào công cụ 'So sánh URL' để tô sáng từng ký tự khác bảng mã."
                ),
                Arrays.asList("HOMOGRAPH", "UNICODE", "PUNYCODE", "IDN", "MIXED_SCRIPT")
        ));

        // 1. Chữ & số dễ nhầm + Mạo danh thương hiệu
        String confusableFake = "https://m0mo.vn/nhan-qua";
        int zeroIdx = confusableFake.indexOf('0');
        list.add(new GuideTopic(
                "guide_confusable",
                "Tráo chữ và số dễ nhầm (o/0, l/1, rn/m)",
                "Hay gặp",
                "Thay thế ký tự có hình dáng gần giống như số '0' thay 'o', số '1' hoặc chữ 'I' thay 'l', 'rn' thay 'm'.",
                "Kẻ lừa đảo có thể đăng ký tên miền gần giống thương hiệu nổi tiếng. "
                        + "Trên màn hình điện thoại nhỏ, người dùng đọc lướt rất dễ tưởng nhầm 'm0mo.vn' là 'momo.vn'.",
                "https://momo.vn/nhan-qua",
                confusableFake,
                zeroIdx,
                zeroIdx + 1,
                Arrays.asList(
                        "Số '0' nằm xen giữa các chữ cái thay cho chữ 'o' (hoặc số '1'/'I' thay chữ 'l').",
                        "Cụm hai chữ 'rn' đứng cạnh nhau giả dạng chữ 'm'.",
                        "Tên miền chỉ lệch đúng 1–2 ký tự so với tên miền chính chủ."
                ),
                Arrays.asList(
                        "Đọc chậm từng ký tự phần tên miền thực mà SafeScan tách riêng.",
                        "Ưu tiên mở trực tiếp ứng dụng ngân hàng/ví chính thức thay vì bấm QR lạ."
                ),
                Arrays.asList("CONFUSABLE", "LOOKALIKE", "TYPO", "BRAND", "DIGIT")
        ));

        // 2. Thủ thuật '@'
        String atFake = "https://vietcombank.com.vn@login-xacminh.xyz";
        int atPartEnd = atFake.indexOf('@') + 1;
        list.add(new GuideTopic(
                "guide_at_trick",
                "Đánh lừa bằng ký tự '@' trong URL",
                "Nguy hiểm",
                "Đặt tên thương hiệu uy tín phía trước '@' để đánh lạc hướng, còn máy chủ thật nằm sau '@'.",
                "Khi dấu '@' nằm trong phần địa chỉ máy chủ của đường dẫn, phần trước nó có thể là thông tin đăng nhập, còn phần sau mới xác định máy chủ sẽ kết nối.",
                "https://vietcombank.com.vn/login",
                atFake,
                8,
                atPartEnd,
                Arrays.asList(
                        "Xuất hiện ký tự '@' ngay trong phần đầu địa chỉ web (trước dấu '/' đầu tiên).",
                        "Tên thương hiệu quen thuộc nằm bên trái dấu '@', còn bên phải là tên miền xa lạ."
                ),
                Arrays.asList(
                        "Luôn nhìn vào 'Tên miền thực' đứng SAU ký tự '@' trong báo cáo SafeScan.",
                        "Cảnh giác khi địa chỉ máy chủ của liên kết đăng nhập chứa dấu '@'."
                ),
                Arrays.asList("AT_TRICK", "AT_SYMBOL", "USERINFO", "CREDENTIAL", "@")
        ));

        // 3. Che tên miền thật trong Subdomain
        String subdomainFake = "https://dichvucong.gov.vn.xacminh-hoso.top";
        int realStart = subdomainFake.indexOf("xacminh-hoso.top");
        list.add(new GuideTopic(
                "guide_subdomain",
                "Che tên miền thật bằng tên miền phụ",
                "Phổ biến",
                "Nhét tên miền chính chủ vào phần đầu (subdomain), đẩy tên miền kiểm soát thật ra phía sau.",
                "Quyền kiểm soát tên miền đọc từ PHẢI sang TRÁI ngay trước dấu '/' đầu tiên. "
                        + "Kẻ sở hữu 'xacminh-hoso.top' có thể đặt bất kỳ tên ngân hàng hoặc cơ quan nào ở phần subdomain phía trước.",
                "https://dichvucong.gov.vn/tra-cuu",
                subdomainFake,
                realStart,
                subdomainFake.length(),
                Arrays.asList(
                        "Tên miền rất dài với nhiều dấu chấm liên tiếp.",
                        "Tên thương hiệu hoặc 'gov.vn' xuất hiện ở đầu, nhưng phần kết thúc trước dấu '/' lại khác hẳn."
                ),
                Arrays.asList(
                        "Kiểm tra mục 'Tên miền chính' trong báo cáo SafeScan.",
                        "Dùng chức năng 'So sánh URL' để đối chiếu trực tiếp hai tên miền."
                ),
                Arrays.asList("SUBDOMAIN", "NESTED_DOMAIN")
        ));

        // 4. Link rút gọn, IP thô, HTTP & TLD rủi ro cao
        String disguiseFake = "http://bit.ly/3xNhanThuong";
        list.add(new GuideTopic(
                "guide_url_disguise",
                "Link rút gọn, địa chỉ IP trực tiếp, HTTP & đuôi miền lạ",
                "Cần cảnh giác",
                "Ẩn địa chỉ đích qua link rút gọn, trỏ thẳng về dãy số IP hoặc thiếu mã hóa HTTPS.",
                "Kẻ lừa đảo hay bọc link độc hại qua dịch vụ rút gọn (bit.ly, tinyurl...) để qua mặt mắt thường, hoặc dùng giao thức HTTP không mã hóa và các đuôi miền giá rẻ (.xyz, .top, .tk).",
                "https://shopee.vn/khuyen-mai",
                disguiseFake,
                0,
                13,
                Arrays.asList(
                        "Tên miền là dịch vụ rút gọn không cho biết trang đích cuối cùng.",
                        "Địa chỉ máy chủ là dãy số IP như 'http://103.x.x.x'.",
                        "Giao thức chỉ là 'http://' (thiếu 's') trên trang yêu cầu đăng nhập hoặc OTP."
                ),
                Arrays.asList(
                        "Không nhập thông tin nhạy cảm hoặc chuyển tiền trên link rút gọn chưa rõ đích thực.",
                        "Tuyệt đối không đăng nhập ngân hàng trên kết nối HTTP không mã hóa."
                ),
                Arrays.asList("SHORT", "IP_", "IP_ADDRESS", "HTTP", "TLD")
        ));

        // 5. Hiểu Safe Browsing, RDAP & quét QR an toàn
        list.add(new GuideTopic(
                "guide_online_and_qr",
                "Hiểu kết quả kiểm tra và quét QR an toàn",
                "Kiến thức nền",
                "Vì sao chưa phát hiện cảnh báo không đồng nghĩa với an toàn, và tuổi tên miền có ý nghĩa gì.",
                "Google Safe Browsing giúp đối chiếu URL với danh sách mối đe dọa đã biết, còn RDAP cho biết ngày đăng ký tên miền. "
                        + "Trang lừa đảo mới tạo vài giờ có thể chưa vào danh sách đen, và thông tin đăng ký có thể không tra cứu được cho một số tên miền.",
                "https://tiki.vn",
                "https://tiki-khuyenmai.example (ví dụ tên miền mới tạo)",
                8,
                32,
                Arrays.asList(
                        "Nếu báo cáo cho biết không có mạng hoặc không thể kiểm tra trực tuyến, kết quả vẫn chưa được xác minh đầy đủ.",
                        "Tem mã QR tại quán ăn, bãi xe có dấu hiệu bị dán đè lên trên mã cũ."
                ),
                Arrays.asList(
                        "Luôn xem trước nội dung bằng SafeScan thay vì tự động mở website khi quét QR.",
                        "Kiểm tra đúng tên chủ tài khoản nhận tiền trước khi bấm xác nhận chuyển khoản."
                ),
                Arrays.asList("OTHER", "RDAP", "GENERAL")
        ));

        this.topics = Collections.unmodifiableList(list);
    }

    public List<GuideTopic> getAllTopics() {
        return topics;
    }

    public GuideTopic findTopicForRuleCode(String ruleCode) {
        int idx = findIndexForRuleCode(ruleCode);
        if (idx >= 0) {
            return topics.get(idx);
        }
        return topics.get(topics.size() - 1);
    }

    public int findIndexForRuleCode(String ruleCode) {
        if (ruleCode == null || ruleCode.trim().isEmpty()) {
            return -1;
        }
        String upper = ruleCode.trim().toUpperCase(Locale.ROOT);
        for (int i = 0; i < topics.size(); i++) {
            if (topics.get(i).matchesRuleCode(upper)) {
                return i;
            }
        }
        return topics.size() - 1;
    }
}
