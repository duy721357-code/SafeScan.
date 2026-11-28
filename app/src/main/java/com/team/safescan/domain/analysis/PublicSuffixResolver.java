package com.team.safescan.domain.analysis;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.Reader;
import java.net.IDN;
import java.util.HashSet;
import java.util.Locale;
import java.util.Set;

public final class PublicSuffixResolver {
    private final Set<String> suffixRules = new HashSet<>();

    public PublicSuffixResolver(Reader source) throws IOException {
        BufferedReader reader = new BufferedReader(source);
        String line;
        while ((line = reader.readLine()) != null) {
            line = line.trim();
            if (line.isEmpty() || line.startsWith("//")) continue;
            String prefix = line.startsWith("!" ) ? "!" : line.startsWith("*.") ? "*." : "";
            String rule = IDN.toASCII(line.substring(prefix.length()), IDN.USE_STD3_ASCII_RULES).toLowerCase(Locale.ROOT);
            suffixRules.add(prefix + rule);
        }
        if (suffixRules.isEmpty()) throw new IOException("Thiếu dữ liệu Public Suffix List.");
    }

    public String resolve(String hostname) {
        String ascii = new UnicodeDetector().toAscii(hostname);
        if (UrlParser.isIp(ascii)) return null;
        String[] labels = ascii.split("\\.");
        int suffixLength = 1;
        for (int i = 0; i < labels.length; i++) {
            String candidate = join(labels, i);
            int count = labels.length - i;
            if (suffixRules.contains("!" + candidate)) {
                suffixLength = count - 1;
                break;
            }
            if (suffixRules.contains(candidate)) suffixLength = Math.max(suffixLength, count);
            if (i > 0 && suffixRules.contains("*." + candidate)) suffixLength = Math.max(suffixLength, count + 1);
        }
        return labels.length <= suffixLength ? null : IDN.toUnicode(join(labels, labels.length - suffixLength - 1));
    }

    private static String join(String[] labels, int start) {
        return String.join(".", java.util.Arrays.copyOfRange(labels, start, labels.length));
    }
}
