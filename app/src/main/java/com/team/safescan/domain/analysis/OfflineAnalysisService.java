package com.team.safescan.domain.analysis;

import com.team.safescan.domain.model.*;
import java.io.*;
import java.net.URI;
import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public final class OfflineAnalysisService implements OfflineAnalyzer {
    private final UrlParser urlParser = new UrlParser();
    private final PublicSuffixResolver suffixResolver;
    private final UnicodeDetector unicodeDetector = new UnicodeDetector();
    private final HomographDetector homographDetector;
    private final LookalikeDetector lookalikeDetector;
    private final String engineVersion = "offline-rules-v1.1-icu76-psl921f7ab";

    public OfflineAnalysisService(Reader suffixes, Reader confusables, Reader brands) throws IOException {
        suffixResolver = new PublicSuffixResolver(suffixes);
        Set<String> brandDomains = readBrands(brands);
        homographDetector = new HomographDetector(confusables, brandDomains);
        lookalikeDetector = new LookalikeDetector(brandDomains);
    }

    private Set<String> readBrands(Reader source) throws IOException {
        StringBuilder json = new StringBuilder();
        char[] buffer = new char[2048];
        for (int n; (n=source.read(buffer))!=-1;) json.append(buffer,0,n);
        String input = json.toString().trim();
        if (!input.matches("\\[\\s*\"[a-zA-Z0-9.-]+\"(?:\\s*,\\s*\"[a-zA-Z0-9.-]+\")*\\s*\\]")) throw new IOException("Danh sách thương hiệu không hợp lệ.");
        Set<String> result = new LinkedHashSet<>();
        Matcher matcher = Pattern.compile("\"([a-zA-Z0-9.-]+)\"").matcher(input);
        while (matcher.find()) result.add(unicodeDetector.toUnicode(matcher.group(1)));
        return result;
    }

    @Override
    public OfflineAnalysisResult analyze(ScanRequest request) {
        String hostname, ascii, registeredDomain, unicode;
        URI uri;
        try {
            uri = urlParser.parse(request.getRawInput());
            hostname = urlParser.extractHostname(uri);
            ascii = unicodeDetector.toAscii(hostname);
            unicode = unicodeDetector.toUnicode(ascii);
            registeredDomain = suffixResolver.resolve(ascii);
        } catch (IllegalArgumentException e) {
            return new OfflineAnalysisResult(request.getRequestId(), null, null, null,
                    Collections.emptyList(), engineVersion, OfflineStatus.INVALID_URL);
        }
        List<Finding> findings = collectUrlFindings(uri, unicode);
        if (registeredDomain != null) {
            // Mixed scripts alone are not evidence; only brand-matched confusables are reported.
            findings.addAll(homographDetector.detect(registeredDomain));
            findings.addAll(lookalikeDetector.detect(unicode, registeredDomain));
        }
        return new OfflineAnalysisResult(request.getRequestId(), hostname, ascii, registeredDomain, findings,
                engineVersion, findings.isEmpty() ? OfflineStatus.NO_INDICATOR_DETECTED : OfflineStatus.SUSPICIOUS_INDICATORS_FOUND);
    }

    private List<Finding> collectUrlFindings(URI uri, String hostname) {
        List<Finding> findings = new ArrayList<>();
        if (uri.getRawAuthority().indexOf('@') >= 0) {
            findings.add(new Finding("USERINFO_HOST", "HIGH_SUSPICION", hostname, "@", "U+0040", -1,
                    null, "URL có phần userinfo trước dấu @; tên miền thật nằm sau dấu @."));
        }
        return findings;
    }
}
