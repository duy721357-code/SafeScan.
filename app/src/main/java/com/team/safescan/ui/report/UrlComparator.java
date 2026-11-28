package com.team.safescan.ui.report;

import com.team.safescan.domain.analysis.UnicodeDetector;
import com.team.safescan.domain.analysis.UrlParser;

import java.net.URI;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Bộ phân tích & so sánh 2 URL (tái sử dụng {@link UrlParser}, {@link UnicodeDetector}
 * và nhận tên miền chính từ Public Suffix List của F2).
 */
public final class UrlComparator {

    @FunctionalInterface
    public interface DomainResolver {
        String resolveRegisteredDomain(String asciiHostname);
    }

    private static final Set<String> FALLBACK_MULTI_PART_SUFFIXES = new HashSet<>(Arrays.asList(
            "com.vn", "net.vn", "org.vn", "gov.vn", "edu.vn", "biz.vn",
            "info.vn", "name.vn", "pro.vn", "health.vn", "ac.vn", "int.vn",
            "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk",
            "com.au", "net.au", "org.au", "edu.au",
            "co.jp", "ne.jp", "or.jp", "ac.jp",
            "com.sg", "com.hk", "co.kr", "com.tw", "com.cn",
            "com.br", "co.id", "co.th", "com.my", "com.ph",
            "github.io", "gitlab.io", "pages.dev", "vercel.app",
            "netlify.app", "web.app", "firebaseapp.com", "herokuapp.com",
            "appspot.com", "blogspot.com"
    ));

    private static final Map<Character, Character> CONFUSABLE_TO_LATIN = buildConfusableMap();
    private static final Set<Character> CYRILLIC_HOMOGRAPHS = buildCyrillicHomographSet();
    private static final Set<Character> GREEK_HOMOGRAPHS = buildGreekHomographSet();

    private final UrlParser urlParser = new UrlParser();
    private final UnicodeDetector unicodeDetector = new UnicodeDetector();
    private final DomainResolver domainResolver;

    public UrlComparator() {
        this(null);
    }

    public UrlComparator(DomainResolver domainResolver) {
        this.domainResolver = domainResolver;
    }

    public enum ComparisonStatus {
        IDENTICAL,
        SAME_REAL_DOMAIN_DIFFERENT_DETAILS,
        HOMOGRAPH_OR_LOOKALIKE_SPOOF,
        DIFFERENT_REAL_DOMAIN,
        INVALID_INPUT
    }

    public static final class ParsedUrl {
        private final String rawInput;
        private final boolean valid;
        private final String errorMessage;
        private final String scheme;
        private final String userInfoBeforeAt;
        private final String rawHost;
        private final String unicodeHost;
        private final String punycodeHost;
        private final String realDomain;
        private final String subdomain;
        private final String port;
        private final String pathAndQuery;
        private final boolean hasBackslashInAuthority;

        private ParsedUrl(String rawInput,
                          boolean valid,
                          String errorMessage,
                          String scheme,
                          String userInfoBeforeAt,
                          String rawHost,
                          String unicodeHost,
                          String punycodeHost,
                          String realDomain,
                          String subdomain,
                          String port,
                          String pathAndQuery,
                          boolean hasBackslashInAuthority) {
            this.rawInput = rawInput != null ? rawInput : "";
            this.valid = valid;
            this.errorMessage = errorMessage != null ? errorMessage : "";
            this.scheme = scheme != null ? scheme : "";
            this.userInfoBeforeAt = userInfoBeforeAt != null ? userInfoBeforeAt : "";
            this.rawHost = rawHost != null ? rawHost : "";
            this.unicodeHost = unicodeHost != null ? unicodeHost : "";
            this.punycodeHost = punycodeHost != null ? punycodeHost : "";
            this.realDomain = realDomain != null ? realDomain : "";
            this.subdomain = subdomain != null ? subdomain : "";
            this.port = port != null ? port : "";
            this.pathAndQuery = pathAndQuery != null ? pathAndQuery : "";
            this.hasBackslashInAuthority = hasBackslashInAuthority;
        }

        public static ParsedUrl invalid(String rawInput, String errorMessage) {
            return new ParsedUrl(rawInput, false, errorMessage,
                    "", "", "", "", "", "", "", "", "", false);
        }

        public String getRawInput() {
            return rawInput;
        }

        public boolean isValid() {
            return valid;
        }

        public String getErrorMessage() {
            return errorMessage;
        }

        public String getScheme() {
            return scheme;
        }

        public String getUserInfoBeforeAt() {
            return userInfoBeforeAt;
        }

        public String getRawHost() {
            return rawHost;
        }

        public String getUnicodeHost() {
            return unicodeHost;
        }

        public String getPunycodeHost() {
            return punycodeHost;
        }

        public String getRealDomain() {
            return realDomain;
        }

        public String getSubdomain() {
            return subdomain;
        }

        public String getPort() {
            return port;
        }

        public String getPathAndQuery() {
            return pathAndQuery;
        }

        public boolean isHasBackslashInAuthority() {
            return hasBackslashInAuthority;
        }
    }

    public static final class CharDifference {
        private final int index1;
        private final int index2;
        private final String char1;
        private final String char2;
        private final String codePoint1;
        private final String codePoint2;
        private final boolean deceptiveLookalike;
        private final String description;

        public CharDifference(int index1,
                              int index2,
                              String char1,
                              String char2,
                              String codePoint1,
                              String codePoint2,
                              boolean deceptiveLookalike,
                              String description) {
            this.index1 = index1;
            this.index2 = index2;
            this.char1 = char1;
            this.char2 = char2;
            this.codePoint1 = codePoint1;
            this.codePoint2 = codePoint2;
            this.deceptiveLookalike = deceptiveLookalike;
            this.description = description;
        }

        public int getIndex1() {
            return index1;
        }

        public int getIndex2() {
            return index2;
        }

        public String getChar1() {
            return char1;
        }

        public String getChar2() {
            return char2;
        }

        public String getCodePoint1() {
            return codePoint1;
        }

        public String getCodePoint2() {
            return codePoint2;
        }

        public boolean isDeceptiveLookalike() {
            return deceptiveLookalike;
        }

        public String getDescription() {
            return description;
        }
    }

    public static final class ComparisonResult {
        private final ParsedUrl url1;
        private final ParsedUrl url2;
        private final ComparisonStatus status;
        private final String verdictTitle;
        private final String verdictExplanation;
        private final List<CharDifference> charDifferences;
        private final List<Integer> host1DiffIndices;
        private final List<Integer> host2DiffIndices;
        private final List<String> keyDifferences;

        public ComparisonResult(ParsedUrl url1,
                                ParsedUrl url2,
                                ComparisonStatus status,
                                String verdictTitle,
                                String verdictExplanation,
                                List<CharDifference> charDifferences,
                                List<Integer> host1DiffIndices,
                                List<Integer> host2DiffIndices,
                                List<String> keyDifferences) {
            this.url1 = url1;
            this.url2 = url2;
            this.status = status;
            this.verdictTitle = verdictTitle;
            this.verdictExplanation = verdictExplanation;
            this.charDifferences = Collections.unmodifiableList(new ArrayList<>(charDifferences));
            this.host1DiffIndices = Collections.unmodifiableList(new ArrayList<>(host1DiffIndices));
            this.host2DiffIndices = Collections.unmodifiableList(new ArrayList<>(host2DiffIndices));
            this.keyDifferences = Collections.unmodifiableList(new ArrayList<>(keyDifferences));
        }

        public ParsedUrl getUrl1() {
            return url1;
        }

        public ParsedUrl getUrl2() {
            return url2;
        }

        public ComparisonStatus getStatus() {
            return status;
        }

        public String getVerdictTitle() {
            return verdictTitle;
        }

        public String getVerdictExplanation() {
            return verdictExplanation;
        }

        public List<CharDifference> getCharDifferences() {
            return charDifferences;
        }

        public List<Integer> getHost1DiffIndices() {
            return host1DiffIndices;
        }

        public List<Integer> getHost2DiffIndices() {
            return host2DiffIndices;
        }

        public List<String> getKeyDifferences() {
            return keyDifferences;
        }
    }

    public ParsedUrl parseUrl(String rawInput) {
        return parseUrl(rawInput, null);
    }

    public ParsedUrl parseUrl(String rawInput, String resolvedRegisteredDomain) {
        if (rawInput == null || UrlParser.trimInput(rawInput).isEmpty()) {
            return ParsedUrl.invalid(rawInput, "URL đang trống.");
        }
        String trimmed = UrlParser.trimInput(rawInput);

        // Chặn các chuỗi có dấu ':' nhưng không ghi rõ giao thức http:// hoặc https://
        // (ví dụ: facebook.com:9999, javascript:alert(1), tel:123) để đồng bộ chặt với UrlParser.parse của F2.
        boolean hasSchemeSeparator = findSchemeSeparator(trimmed) >= 0;
        if (!hasSchemeSeparator && trimmed.contains(":")) {
            return ParsedUrl.invalid(rawInput,
                    "Đường dẫn cần ghi rõ giao thức http:// hoặc https:// hợp lệ.");
        }

        String candidate;
        URI uri;
        String rawHost;
        String punycodeHost;
        String unicodeHost;
        try {
            candidate = hasSchemeSeparator ? trimmed : urlParser.normalizeInput(trimmed);
            uri = urlParser.parse(candidate);
            rawHost = urlParser.extractHostname(uri);
            punycodeHost = unicodeDetector.toAscii(rawHost);
            unicodeHost = unicodeDetector.toUnicode(punycodeHost);
            // Nếu đầu vào không dùng punycode mà có chữ hoa cố ý (như I thay l), giữ nguyên chữ hoa từ rawHost
            if (!rawHost.toLowerCase(Locale.ROOT).contains("xn--")
                    && unicodeHost.equalsIgnoreCase(rawHost)) {
                unicodeHost = rawHost;
            }
        } catch (IllegalArgumentException e) {
            return ParsedUrl.invalid(rawInput,
                    e.getMessage() != null ? e.getMessage() : "Đường dẫn HTTP/HTTPS không hợp lệ.");
        }

        String scheme = uri.getScheme() != null ? uri.getScheme().toLowerCase(Locale.ROOT) : "";
        String authority = uri.getRawAuthority() != null ? uri.getRawAuthority() : "";
        String userInfo = "";
        int atIndex = authority.lastIndexOf('@');
        if (atIndex >= 0) {
            userInfo = authority.substring(0, atIndex);
        }
        String port = uri.getPort() >= 0 ? String.valueOf(uri.getPort()) : "";

        StringBuilder pathBuilder = new StringBuilder();
        if (uri.getRawPath() != null && !uri.getRawPath().isEmpty()) {
            pathBuilder.append(uri.getRawPath());
        }
        if (uri.getRawQuery() != null) {
            pathBuilder.append('?').append(uri.getRawQuery());
        }
        if (uri.getRawFragment() != null) {
            pathBuilder.append('#').append(uri.getRawFragment());
        }
        String pathAndQuery = pathBuilder.toString();

        String resolved = resolvedRegisteredDomain;
        if ((resolved == null || resolved.isEmpty()) && domainResolver != null) {
            resolved = domainResolver.resolveRegisteredDomain(punycodeHost);
        }
        String[] domainParts = splitDomainParts(unicodeHost, resolved);
        String subdomain = domainParts[0];
        String realDomain = domainParts[1];

        return new ParsedUrl(
                trimmed,
                true,
                "",
                scheme,
                userInfo,
                rawHost,
                unicodeHost,
                punycodeHost,
                realDomain,
                subdomain,
                port,
                pathAndQuery,
                false
        );
    }

    public ComparisonResult compare(String rawUrl1, String rawUrl2) {
        return compare(rawUrl1, rawUrl2, null, null);
    }

    public ComparisonResult compare(String rawUrl1,
                                    String rawUrl2,
                                    String resolvedDomain1,
                                    String resolvedDomain2) {
        ParsedUrl p1 = parseUrl(rawUrl1, resolvedDomain1);
        ParsedUrl p2 = parseUrl(rawUrl2, resolvedDomain2);

        if (!p1.isValid() || !p2.isValid()) {
            List<String> errors = new ArrayList<>();
            if (!p1.isValid()) {
                errors.add("URL 1 không hợp lệ: " + p1.getErrorMessage());
            }
            if (!p2.isValid()) {
                errors.add("URL 2 không hợp lệ: " + p2.getErrorMessage());
            }
            return new ComparisonResult(
                    p1,
                    p2,
                    ComparisonStatus.INVALID_INPUT,
                    "Chưa thể so sánh do URL không hợp lệ",
                    "Vui lòng nhập đầy đủ 2 liên kết web hợp lệ (ví dụ: https://vietcombank.com.vn).",
                    Collections.<CharDifference>emptyList(),
                    Collections.<Integer>emptyList(),
                    Collections.<Integer>emptyList(),
                    errors
            );
        }

        List<CharDifference> charDiffs = new ArrayList<>();
        List<Integer> diffIdx1 = new ArrayList<>();
        List<Integer> diffIdx2 = new ArrayList<>();
        alignAndDiffHosts(p1.getUnicodeHost(), p2.getUnicodeHost(), charDiffs, diffIdx1, diffIdx2);

        List<String> keyDiffs = new ArrayList<>();
        boolean hasDeceptiveCharDiff = false;
        for (CharDifference diff : charDiffs) {
            if (diff.isDeceptiveLookalike()) {
                hasDeceptiveCharDiff = true;
            }
        }

        // Kiểm tra thủ thuật đa ký tự như 'rn' <-> 'm', 'vv' <-> 'w'
        boolean hasMultiCharLookalike = detectMultiCharLookalike(
                p1.getRealDomain(), p2.getRealDomain(), keyDiffs);

        // Kiểm tra khác biệt cấu trúc
        if (!p1.getUserInfoBeforeAt().isEmpty() || !p2.getUserInfoBeforeAt().isEmpty()) {
            if (!p1.getUserInfoBeforeAt().equals(p2.getUserInfoBeforeAt())) {
                if (!p1.getUserInfoBeforeAt().isEmpty()) {
                    keyDiffs.add("URL 1 có phần '" + p1.getUserInfoBeforeAt()
                            + "' đứng trước '@' nhằm đánh lừa mắt nhìn; tên miền thực sự là '"
                            + p1.getRealDomain() + "'.");
                }
                if (!p2.getUserInfoBeforeAt().isEmpty()) {
                    keyDiffs.add("URL 2 có phần '" + p2.getUserInfoBeforeAt()
                            + "' đứng trước '@' nhằm đánh lừa mắt nhìn; tên miền thực sự là '"
                            + p2.getRealDomain() + "'.");
                }
            }
        }

        boolean sameRealDomain = p1.getRealDomain().equalsIgnoreCase(p2.getRealDomain());
        if (!sameRealDomain) {
            String lowerSub1 = p1.getSubdomain().toLowerCase(Locale.ROOT);
            String lowerSub2 = p2.getSubdomain().toLowerCase(Locale.ROOT);
            String lowerReal1 = p1.getRealDomain().toLowerCase(Locale.ROOT);
            String lowerReal2 = p2.getRealDomain().toLowerCase(Locale.ROOT);

            if (!lowerSub2.isEmpty() && lowerSub2.contains(lowerReal1)) {
                keyDiffs.add("URL 2 nhét tên miền '" + p1.getRealDomain()
                        + "' vào phần subdomain phía trước; tên miền thực sự kiểm soát lại là '"
                        + p2.getRealDomain() + "'.");
            } else if (!lowerSub1.isEmpty() && lowerSub1.contains(lowerReal2)) {
                keyDiffs.add("URL 1 nhét tên miền '" + p2.getRealDomain()
                        + "' vào phần subdomain phía trước; tên miền thực sự kiểm soát lại là '"
                        + p1.getRealDomain() + "'.");
            } else {
                keyDiffs.add("Tên miền thực (eTLD+1) khác nhau: '" + p1.getRealDomain()
                        + "' so với '" + p2.getRealDomain() + "'.");
            }
        }

        if (!p1.getPunycodeHost().equalsIgnoreCase(p1.getUnicodeHost())
                || !p2.getPunycodeHost().equalsIgnoreCase(p2.getUnicodeHost())) {
            if (!p1.getPunycodeHost().equalsIgnoreCase(p1.getUnicodeHost())) {
                keyDiffs.add("URL 1 chứa ký tự Unicode quốc tế (Punycode: " + p1.getPunycodeHost() + ").");
            }
            if (!p2.getPunycodeHost().equalsIgnoreCase(p2.getUnicodeHost())) {
                keyDiffs.add("URL 2 chứa ký tự Unicode quốc tế (Punycode: " + p2.getPunycodeHost() + ").");
            }
        }

        if (!p1.getSubdomain().equalsIgnoreCase(p2.getSubdomain())) {
            keyDiffs.add("Subdomain khác nhau: '"
                    + displayOrDash(p1.getSubdomain()) + "' so với '"
                    + displayOrDash(p2.getSubdomain()) + "'.");
        }

        if (!p1.getScheme().equals(p2.getScheme())) {
            keyDiffs.add("Giao thức khác nhau: '"
                    + displayScheme(p1.getScheme()) + "' so với '"
                    + displayScheme(p2.getScheme()) + "'.");
        }

        if (!p1.getPathAndQuery().equals(p2.getPathAndQuery())) {
            keyDiffs.add("Đường dẫn / tham số phía sau khác nhau: '"
                    + displayOrDash(p1.getPathAndQuery()) + "' so với '"
                    + displayOrDash(p2.getPathAndQuery()) + "'.");
        }

        if (p1.isHasBackslashInAuthority() || p2.isHasBackslashInAuthority()) {
            keyDiffs.add("Phát hiện dấu '\\' ngăn cách bất thường gần tên miền (thủ thuật đánh lừa khi kết hợp '@').");
        }

        boolean sameHostExact = p1.getUnicodeHost().equalsIgnoreCase(p2.getUnicodeHost()) && charDiffs.isEmpty();
        boolean fullyIdentical = sameHostExact
                && p1.getScheme().equals(p2.getScheme())
                && p1.getUserInfoBeforeAt().equals(p2.getUserInfoBeforeAt())
                && p1.getPort().equals(p2.getPort())
                && p1.getPathAndQuery().equals(p2.getPathAndQuery());

        ComparisonStatus status;
        String verdictTitle;
        String verdictExplanation;

        if (fullyIdentical) {
            status = ComparisonStatus.IDENTICAL;
            verdictTitle = "Hai URL hoàn toàn trùng khớp";
            verdictExplanation = "Cả tên miền thực ('" + p1.getRealDomain()
                    + "'), từng ký tự và đường dẫn của 2 liên kết đều giống hệt nhau.";
        } else if (hasDeceptiveCharDiff || hasMultiCharLookalike || (!sameRealDomain && looksSkeletonSimilar(p1.getRealDomain(), p2.getRealDomain()))) {
            status = ComparisonStatus.HOMOGRAPH_OR_LOOKALIKE_SPOOF;
            verdictTitle = "Cảnh báo: Hai tên miền cố tình làm giống nhau để đánh lừa!";
            verdictExplanation = "Dù nhìn thoáng qua rất giống nhau, SafeScan phát hiện có ký tự bị đánh tráo bằng bảng mã Unicode khác (Homograph) hoặc chữ/số dễ nhầm giữa '"
                    + p1.getUnicodeHost() + "' và '" + p2.getUnicodeHost() + "'.";
        } else if (sameRealDomain) {
            status = ComparisonStatus.SAME_REAL_DOMAIN_DIFFERENT_DETAILS;
            verdictTitle = "Cùng tên miền thực nhưng khác chi tiết";
            verdictExplanation = "Cả 2 URL cùng thuộc quyền quản lý của tên miền thực '"
                    + p1.getRealDomain()
                    + "', nhưng khác nhau ở giao thức, subdomain, thông tin trước '@' hoặc đường dẫn.";
        } else {
            status = ComparisonStatus.DIFFERENT_REAL_DOMAIN;
            verdictTitle = "Hai URL trỏ tới hai tên miền thực khác nhau";
            verdictExplanation = "URL 1 trỏ về '" + p1.getRealDomain()
                    + "', còn URL 2 trỏ về '" + p2.getRealDomain()
                    + "'. Không phải cùng một website chủ quản.";
        }

        return new ComparisonResult(
                p1,
                p2,
                status,
                verdictTitle,
                verdictExplanation,
                charDiffs,
                diffIdx1,
                diffIdx2,
                keyDiffs
        );
    }

    private void alignAndDiffHosts(String host1,
                                   String host2,
                                   List<CharDifference> outDiffs,
                                   List<Integer> outIdx1,
                                   List<Integer> outIdx2) {
        int n = host1.length();
        int m = host2.length();

        int[][] dp = new int[n + 1][m + 1];
        for (int i = 0; i <= n; i++) {
            dp[i][0] = i;
        }
        for (int j = 0; j <= m; j++) {
            dp[0][j] = j;
        }

        for (int i = 1; i <= n; i++) {
            for (int j = 1; j <= m; j++) {
                char c1 = host1.charAt(i - 1);
                char c2 = host2.charAt(j - 1);
                int subCost = isEffectiveCharEqual(c1, c2) ? 0 : 1;
                int replace = dp[i - 1][j - 1] + subCost;
                int delete = dp[i - 1][j] + 1;
                int insert = dp[i][j - 1] + 1;
                dp[i][j] = Math.min(replace, Math.min(delete, insert));
            }
        }

        // Truy ngược theo thứ tự xuôi
        List<int[]> ops = new ArrayList<>(); // [type: 0=match, 1=sub, 2=del1, 3=ins2, i, j]
        int i = n;
        int j = m;
        while (i > 0 || j > 0) {
            if (i > 0 && j > 0) {
                char c1 = host1.charAt(i - 1);
                char c2 = host2.charAt(j - 1);
                int subCost = isEffectiveCharEqual(c1, c2) ? 0 : 1;
                if (dp[i][j] == dp[i - 1][j - 1] + subCost) {
                    ops.add(new int[]{subCost == 0 ? 0 : 1, i - 1, j - 1});
                    i--;
                    j--;
                    continue;
                }
            }
            if (i > 0 && dp[i][j] == dp[i - 1][j] + 1) {
                ops.add(new int[]{2, i - 1, -1});
                i--;
            } else {
                ops.add(new int[]{3, -1, j - 1});
                j--;
            }
        }
        Collections.reverse(ops);

        for (int[] op : ops) {
            int type = op[0];
            int idx1 = op[1];
            int idx2 = op[2];
            if (type == 0) {
                continue;
            }
            if (type == 1) {
                outIdx1.add(idx1);
                outIdx2.add(idx2);
                char c1 = host1.charAt(idx1);
                char c2 = host2.charAt(idx2);
                boolean lookalike = isLookalikePair(c1, c2);
                String desc = describeSubstitution(idx1, idx2, c1, c2, lookalike);
                outDiffs.add(new CharDifference(
                        idx1,
                        idx2,
                        String.valueOf(c1),
                        String.valueOf(c2),
                        formatCodePoint(c1),
                        formatCodePoint(c2),
                        lookalike,
                        desc
                ));
            } else if (type == 2) {
                outIdx1.add(idx1);
                char c1 = host1.charAt(idx1);
                outDiffs.add(new CharDifference(
                        idx1,
                        -1,
                        String.valueOf(c1),
                        "(thiếu)",
                        formatCodePoint(c1),
                        "-",
                        false,
                        "Vị trí " + (idx1 + 1) + " ở URL 1 có thêm ký tự '" + c1 + "' (" + formatCodePoint(c1) + ") mà URL 2 không có."
                ));
            } else if (type == 3) {
                outIdx2.add(idx2);
                char c2 = host2.charAt(idx2);
                outDiffs.add(new CharDifference(
                        -1,
                        idx2,
                        "(thiếu)",
                        String.valueOf(c2),
                        "-",
                        formatCodePoint(c2),
                        false,
                        "Vị trí " + (idx2 + 1) + " ở URL 2 chèn thêm ký tự '" + c2 + "' (" + formatCodePoint(c2) + ") mà URL 1 không có."
                ));
            }
        }
    }

    /**
     * Tên miền không phân biệt chữ hoa/thường thông thường, NGOẠI TRỪ cặp dễ gây nhầm 'I' (hoa) và 'l' (thường).
     */
    private static boolean isEffectiveCharEqual(char c1, char c2) {
        if (c1 == c2) {
            return true;
        }
        if ((c1 == 'I' && c2 == 'l') || (c1 == 'l' && c2 == 'I')) {
            return false;
        }
        if (c1 < 128 && c2 < 128) {
            return Character.toLowerCase(c1) == Character.toLowerCase(c2);
        }
        return false;
    }

    private static boolean isLookalikePair(char c1, char c2) {
        if (c1 == c2) {
            return false;
        }
        if ((c1 == 'I' && c2 == 'l') || (c1 == 'l' && c2 == 'I')) {
            return true;
        }
        char s1 = toSkeletonChar(c1);
        char s2 = toSkeletonChar(c2);
        return s1 == s2;
    }

    private static char toSkeletonChar(char c) {
        char lower = c < 128 ? Character.toLowerCase(c) : c;
        Character mapped = CONFUSABLE_TO_LATIN.get(lower);
        if (mapped != null) {
            return mapped;
        }
        // Riêng 'I' hoa cần check trước khi lowercase
        if (c == 'I') {
            return 'l';
        }
        return lower;
    }

    private static boolean looksSkeletonSimilar(String domain1, String domain2) {
        if (domain1.isEmpty() || domain2.isEmpty()) {
            return false;
        }
        String sk1 = buildSkeleton(domain1);
        String sk2 = buildSkeleton(domain2);
        if (sk1.equals(sk2)) {
            return true;
        }
        // Chỉ so khoảng cách chỉnh sửa trên nhãn chính (trước dấu chấm đầu tiên) và cùng đuôi miền,
        // tránh việc 2 tên miền ngắn cùng đuôi dài (như a.github.io và b.github.io) bị nhận nhầm là giả mạo.
        int dot1 = domain1.indexOf('.');
        int dot2 = domain2.indexOf('.');
        if (dot1 <= 0 || dot2 <= 0) {
            return false;
        }
        String suffix1 = domain1.substring(dot1);
        String suffix2 = domain2.substring(dot2);
        if (!suffix1.equalsIgnoreCase(suffix2)) {
            return false;
        }
        String label1 = buildSkeleton(domain1.substring(0, dot1));
        String label2 = buildSkeleton(domain2.substring(0, dot2));
        if (label1.equals(label2)) {
            return true;
        }
        if (Math.min(label1.length(), label2.length()) >= 5
                && Math.abs(label1.length() - label2.length()) <= 1) {
            return levenshtein(label1, label2) <= 1;
        }
        return false;
    }

    private static String buildSkeleton(String domain) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < domain.length(); i++) {
            sb.append(toSkeletonChar(domain.charAt(i)));
        }
        return sb.toString()
                .replace("rn", "m")
                .replace("vv", "w");
    }

    private static boolean detectMultiCharLookalike(String d1, String d2, List<String> keyDiffs) {
        String l1 = d1.toLowerCase(Locale.ROOT);
        String l2 = d2.toLowerCase(Locale.ROOT);
        if (l1.equals(l2)) {
            return false;
        }
        if (l1.replace("m", "rn").equals(l2) || l2.replace("m", "rn").equals(l1)) {
            keyDiffs.add("Phát hiện đánh lừa cụm ký tự: ghép 'r' + 'n' ('rn') để giả chữ 'm' giữa hai tên miền.");
            return true;
        }
        if (l1.replace("w", "vv").equals(l2) || l2.replace("w", "vv").equals(l1)) {
            keyDiffs.add("Phát hiện đánh lừa cụm ký tự: ghép 'v' + 'v' ('vv') để giả chữ 'w' giữa hai tên miền.");
            return true;
        }
        return false;
    }

    private static int levenshtein(String a, String b) {
        int[][] dp = new int[a.length() + 1][b.length() + 1];
        for (int i = 0; i <= a.length(); i++) {
            dp[i][0] = i;
        }
        for (int j = 0; j <= b.length(); j++) {
            dp[0][j] = j;
        }
        for (int i = 1; i <= a.length(); i++) {
            for (int j = 1; j <= b.length(); j++) {
                int cost = a.charAt(i - 1) == b.charAt(j - 1) ? 0 : 1;
                dp[i][j] = Math.min(dp[i - 1][j - 1] + cost,
                        Math.min(dp[i - 1][j] + 1, dp[i][j - 1] + 1));
            }
        }
        return dp[a.length()][b.length()];
    }

    private static String describeSubstitution(int idx1, int idx2, char c1, char c2, boolean lookalike) {
        String script1 = detectScriptLabel(c1);
        String script2 = detectScriptLabel(c2);
        String posLabel = (idx1 == idx2)
                ? "Vị trí " + (idx1 + 1)
                : "Vị trí " + (idx1 + 1) + " / " + (idx2 + 1);

        if (lookalike && !script1.equals(script2)) {
            return posLabel + ": '" + c1 + "' (" + script1 + ", " + formatCodePoint(c1)
                    + ") khác mã với '" + c2 + "' (" + script2 + ", " + formatCodePoint(c2)
                    + ") dù nhìn giống hệt nhau (Homograph).";
        }
        if (lookalike) {
            return posLabel + ": '" + c1 + "' (" + formatCodePoint(c1)
                    + ") và '" + c2 + "' (" + formatCodePoint(c2)
                    + ") là cặp ký tự rất dễ nhìn nhầm.";
        }
        return posLabel + ": '" + c1 + "' (" + formatCodePoint(c1)
                + ") khác với '" + c2 + "' (" + formatCodePoint(c2) + ").";
    }

    private static String detectScriptLabel(char c) {
        if (CYRILLIC_HOMOGRAPHS.contains(c) || (c >= '\u0400' && c <= '\u04FF')) {
            return "Cyrillic";
        }
        if (GREEK_HOMOGRAPHS.contains(c) || (c >= '\u0370' && c <= '\u03FF')) {
            return "Greek";
        }
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) {
            return "Latin";
        }
        if (c >= '0' && c <= '9') {
            return "Số";
        }
        return "Unicode";
    }

    private static String formatCodePoint(char c) {
        return String.format(Locale.US, "U+%04X", (int) c);
    }

    private static String[] splitDomainParts(String host, String resolvedRegisteredDomain) {
        if (host == null || host.isEmpty()) {
            return new String[]{"", ""};
        }
        String lower = host.toLowerCase(Locale.ROOT);
        if (isIpAddress(lower) || "localhost".equals(lower)) {
            return new String[]{"", lower};
        }

        if (resolvedRegisteredDomain != null && !resolvedRegisteredDomain.trim().isEmpty()) {
            String resolvedLower = resolvedRegisteredDomain.trim().toLowerCase(Locale.ROOT);
            if (lower.equals(resolvedLower)) {
                return new String[]{"", resolvedLower};
            }
            String dotSuffix = "." + resolvedLower;
            if (lower.endsWith(dotSuffix)) {
                String sub = lower.substring(0, lower.length() - dotSuffix.length());
                return new String[]{sub, resolvedLower};
            }
        }

        String[] labels = lower.split("\\.");
        if (labels.length <= 2) {
            return new String[]{"", lower};
        }

        String lastTwo = labels[labels.length - 2] + "." + labels[labels.length - 1];
        int registrableLabelCount = FALLBACK_MULTI_PART_SUFFIXES.contains(lastTwo) ? 3 : 2;
        if (labels.length <= registrableLabelCount) {
            return new String[]{"", lower};
        }

        int splitIdx = labels.length - registrableLabelCount;
        StringBuilder sub = new StringBuilder();
        for (int i = 0; i < splitIdx; i++) {
            if (i > 0) {
                sub.append('.');
            }
            sub.append(labels[i]);
        }
        StringBuilder real = new StringBuilder();
        for (int i = splitIdx; i < labels.length; i++) {
            if (i > splitIdx) {
                real.append('.');
            }
            real.append(labels[i]);
        }
        return new String[]{sub.toString(), real.toString()};
    }

    private static boolean isIpAddress(String host) {
        if (host.startsWith("[") && host.endsWith("]")) {
            return true;
        }
        String[] parts = host.split("\\.");
        if (parts.length != 4) {
            return false;
        }
        for (String part : parts) {
            if (part.isEmpty() || !isAllDigits(part)) {
                return false;
            }
            int val = Integer.parseInt(part);
            if (val < 0 || val > 255) {
                return false;
            }
        }
        return true;
    }

    private static int findSchemeSeparator(String input) {
        int idx = input.indexOf("://");
        if (idx <= 0) {
            return -1;
        }
        for (int i = 0; i < idx; i++) {
            char c = input.charAt(i);
            if (!Character.isLetterOrDigit(c) && c != '+' && c != '-' && c != '.') {
                return -1;
            }
        }
        return idx;
    }

    private static boolean containsWhitespace(String s) {
        for (int i = 0; i < s.length(); i++) {
            if (Character.isWhitespace(s.charAt(i))) {
                return true;
            }
        }
        return false;
    }

    private static boolean isAllDigits(String s) {
        if (s == null || s.isEmpty()) {
            return false;
        }
        for (int i = 0; i < s.length(); i++) {
            if (!Character.isDigit(s.charAt(i))) {
                return false;
            }
        }
        return true;
    }

    private static String displayOrDash(String s) {
        return (s == null || s.isEmpty()) ? "(không có)" : s;
    }

    private static String displayScheme(String s) {
        return (s == null || s.isEmpty()) ? "(không ghi rõ)" : s.toUpperCase(Locale.ROOT);
    }

    private static Map<Character, Character> buildConfusableMap() {
        Map<Character, Character> map = new HashMap<>();
        // ASCII confusables
        map.put('0', 'o');
        map.put('1', 'l');
        map.put('i', 'l');
        map.put('5', 's');
        map.put('2', 'z');
        map.put('8', 'b');
        // Cyrillic homographs
        map.put('\u0430', 'a'); // а
        map.put('\u0410', 'a'); // А
        map.put('\u0435', 'e'); // е
        map.put('\u0415', 'e'); // Е
        map.put('\u043E', 'o'); // о
        map.put('\u041E', 'o'); // О
        map.put('\u0440', 'p'); // р
        map.put('\u0420', 'p'); // Р
        map.put('\u0441', 'c'); // с
        map.put('\u0421', 'c'); // С
        map.put('\u0445', 'x'); // х
        map.put('\u0425', 'x'); // Х
        map.put('\u0443', 'y'); // у
        map.put('\u0456', 'l'); // і
        map.put('\u04CF', 'l'); // ӏ
        map.put('\u0455', 's'); // ѕ
        map.put('\u0458', 'j'); // ј
        map.put('\u04BA', 'h'); // һ
        map.put('\u0501', 'd'); // ԁ
        // Greek homographs
        map.put('\u03B1', 'a'); // α
        map.put('\u03BF', 'o'); // ο
        map.put('\u03BD', 'v'); // ν
        map.put('\u03C1', 'p'); // ρ
        map.put('\u03BA', 'k'); // κ
        map.put('\u03B5', 'e'); // ε
        map.put('\u03B9', 'l'); // ι
        return Collections.unmodifiableMap(map);
    }

    private static Set<Character> buildCyrillicHomographSet() {
        return new HashSet<>(Arrays.asList(
                '\u0430', '\u0410', '\u0435', '\u0415', '\u043E', '\u041E',
                '\u0440', '\u0420', '\u0441', '\u0421', '\u0445', '\u0425',
                '\u0443', '\u0456', '\u04CF', '\u0455', '\u0458', '\u04BA', '\u0501'
        ));
    }

    private static Set<Character> buildGreekHomographSet() {
        return new HashSet<>(Arrays.asList(
                '\u03B1', '\u03BF', '\u03BD', '\u03C1', '\u03BA', '\u03B5', '\u03B9'
        ));
    }
}
