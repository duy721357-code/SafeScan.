package com.team.safescan.domain.analysis;

import java.net.URI;
import java.net.URISyntaxException;
import java.util.Locale;

public final class UrlParser {
    public URI parse(String rawUrl) {
        if (rawUrl == null || rawUrl.length() > 8192) throw invalid();
        String value = trimInput(rawUrl);
        if (value.codePoints().anyMatch(c -> Character.isISOControl(c) || Character.isSpaceChar(c))) throw invalid();
        try {
            URI uri = new URI(value);
            String scheme = uri.getScheme();
            if (scheme == null || !(scheme.equalsIgnoreCase("http") || scheme.equalsIgnoreCase("https"))) throw invalid();
            extractHostname(uri);
            return uri;
        } catch (URISyntaxException e) {
            throw invalid();
        }
    }

    public String normalizeInput(String rawInput) {
        if (rawInput == null || rawInput.length() > 8192) throw invalid();
        String value = trimInput(rawInput);
        if (value.codePoints().anyMatch(c -> Character.isISOControl(c) || Character.isSpaceChar(c))) throw invalid();
        String suggested = suggestHttps(value);
        String normalized = suggested == null ? value : suggested;
        URI uri = parse(normalized);
        String host = new UnicodeDetector().toAscii(extractHostname(uri));
        rejectAmbiguousNumericHost(host);
        return normalized;
    }

    public String suggestHttps(String rawUrl) {
        if (rawUrl == null || rawUrl.length() > 8184) return null;
        String value = trimInput(rawUrl);
        if (value.codePoints().anyMatch(c -> Character.isISOControl(c) || Character.isSpaceChar(c))) return null;
        if (value.isEmpty() || value.startsWith("/") || value.contains("\\")) return null;
        String candidate = "https://" + value;
        try {
            URI uri = parse(candidate);
            if (uri.getRawUserInfo() != null || uri.getRawAuthority().contains("@")) return null;
            String host = new UnicodeDetector().toAscii(extractHostname(uri));
            if (!host.contains(".") && !host.startsWith("[")) return null;
            return candidate;
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    public static String trimInput(String value) {
        int start = 0, end = value.length();
        while (start < end && edgeSpace(value.codePointAt(start))) start += Character.charCount(value.codePointAt(start));
        while (end > start && edgeSpace(value.codePointBefore(end))) end -= Character.charCount(value.codePointBefore(end));
        return value.substring(start, end);
    }

    private static boolean edgeSpace(int codePoint) {
        return Character.isSpaceChar(codePoint) || codePoint == '\t' || codePoint == '\r' || codePoint == '\n';
    }

    public String extractHostname(URI uri) {
        String authority = uri.getRawAuthority();
        if (authority == null || authority.isEmpty()) throw invalid();
        int at = authority.lastIndexOf('@');
        if (at != authority.indexOf('@')) throw invalid();
        String hostPort = authority.substring(at + 1);
        String host;
        String port = null;
        if (hostPort.startsWith("[")) {
            int end = hostPort.indexOf(']');
            if (end < 0 || uri.getHost() == null) throw invalid();
            host = hostPort.substring(0, end + 1);
            if (host.contains("%")) throw invalid();
            if (end + 1 < hostPort.length()) {
                if (hostPort.charAt(end + 1) != ':') throw invalid();
                port = hostPort.substring(end + 2);
            }
        } else {
            int colon = hostPort.lastIndexOf(':');
            host = colon < 0 ? hostPort : hostPort.substring(0, colon);
            if (colon >= 0) port = hostPort.substring(colon + 1);
            if (host.contains(":") || host.contains("%") || host.contains("\\")) throw invalid();
            if (host.endsWith(".")) host = host.substring(0, host.length() - 1);
            if (host.isEmpty() || host.endsWith(".")) throw invalid();
        }
        if (port != null) {
            if (!port.matches("[0-9]{1,5}") || Integer.parseInt(port) > 65535) throw invalid();
        }
        return host;
    }

    static boolean isIpv4(String host) {
        String[] labels = host.split("\\.", -1);
        if (labels.length != 4) return false;
        for (String label : labels) {
            if (!label.matches("0|[1-9][0-9]{0,2}") || Integer.parseInt(label) > 255) return false;
        }
        return true;
    }

    static boolean isIp(String host) { return host.startsWith("[") || isIpv4(host); }

    static void rejectAmbiguousNumericHost(String host) {
        if (isIp(host)) return;
        String last = host.substring(host.lastIndexOf('.') + 1).toLowerCase(Locale.ROOT);
        if (last.matches("[0-9]+|0x[0-9a-f]*")) throw invalid();
    }

    private static IllegalArgumentException invalid() {
        return new IllegalArgumentException("URL HTTP/HTTPS không hợp lệ hoặc không được hỗ trợ.");
    }
}
