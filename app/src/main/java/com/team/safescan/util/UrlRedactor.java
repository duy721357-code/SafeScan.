package com.team.safescan.util;

import com.team.safescan.domain.analysis.UrlParser;
import com.team.safescan.domain.analysis.UnicodeDetector;
import java.net.URI;
import java.util.Locale;

public final class UrlRedactor {
    private UrlRedactor() { }

    public static String redact(String rawUrl) {
        if (rawUrl == null) return null;
        try {
            UrlParser parser = new UrlParser();
            URI uri = parser.parse(parser.normalizeInput(rawUrl));
            String host = parser.extractHostname(uri);
            new UnicodeDetector().toAscii(host);
            return uri.getScheme().toLowerCase(Locale.ROOT) + "://" + host;
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    public static String safeHost(String host) {
        if (host == null || host.isEmpty() || host.matches(".*[/@?#].*") || host.indexOf('\\') >= 0 || host.codePoints().anyMatch(c -> Character.isWhitespace(c) || Character.isISOControl(c))) return null;
        try {
            String validated = new UrlParser().extractHostname(new URI("https://" + host));
            if (!host.equals(validated)) return null;
            new UnicodeDetector().toAscii(host);
            return host;
        } catch (Exception e) { return null; }
    }
}
