package com.team.safescan.domain.analysis;

import java.net.IDN;
import java.text.Normalizer;
import java.util.LinkedHashSet;
import java.util.Locale;
import java.util.Set;

public final class UnicodeDetector {
    public String toAscii(String hostname) {
        if (hostname.startsWith("[")) return hostname.toLowerCase(Locale.ROOT);
        String normalized = Normalizer.normalize(hostname, Normalizer.Form.NFC)
                .replace('\u3002', '.').replace('\uff0e', '.').replace('\uff61', '.')
                .toLowerCase(Locale.ROOT);
        String ascii = IDN.toASCII(normalized, IDN.USE_STD3_ASCII_RULES).toLowerCase(Locale.ROOT);
        if (ascii.isEmpty() || ascii.length() > 253 || ascii.endsWith(".")) throw invalid();
        String[] inputLabels = normalized.split("\\.", -1);
        String[] labels = ascii.split("\\.", -1);
        if (inputLabels.length != labels.length) throw invalid();
        for (int i = 0; i < labels.length; i++) {
            String label = labels[i];
            if (label.isEmpty() || label.length() > 63 || (label.length() >= 4 && label.substring(2, 4).equals("--") && !label.startsWith("xn--"))) throw invalid();
            String decoded = IDN.toUnicode(label, IDN.USE_STD3_ASCII_RULES);
            if (label.startsWith("xn--") && decoded.equalsIgnoreCase(label)) throw invalid();
            // IDNA2003 can silently map modern IDNs to a different host. Reject such mappings.
            if (!inputLabels[i].startsWith("xn--") && !Normalizer.normalize(decoded, Normalizer.Form.NFC).equals(inputLabels[i])) throw invalid();
        }
        UrlParser.rejectAmbiguousNumericHost(ascii);
        return ascii;
    }

    public String toUnicode(String hostname) {
        String ascii = toAscii(hostname);
        return ascii.startsWith("[") ? ascii : IDN.toUnicode(ascii, IDN.USE_STD3_ASCII_RULES);
    }

    public Set<String> detectScripts(String hostname) {
        Set<String> scripts = new LinkedHashSet<>();
        hostname.codePoints().forEach(cp -> {
            Character.UnicodeScript script = Character.UnicodeScript.of(cp);
            if (script != Character.UnicodeScript.COMMON && script != Character.UnicodeScript.INHERITED) scripts.add(script.name());
        });
        return scripts;
    }

    private static IllegalArgumentException invalid() {
        return new IllegalArgumentException("Tên miền IDN không hợp lệ hoặc chưa được hỗ trợ.");
    }
}
