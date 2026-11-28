package com.team.safescan.domain.analysis;

import com.team.safescan.domain.model.Finding;
import java.io.BufferedReader;
import java.io.IOException;
import java.io.Reader;
import java.text.Normalizer;
import java.util.*;

public final class HomographDetector {
    private final Map<String, String> confusableMap = new HashMap<>();
    private final Set<String> brandDomains;
    private final Map<String, String> brandSkeletons = new LinkedHashMap<>();

    public HomographDetector(Reader source, Set<String> brandDomains) throws IOException {
        this.brandDomains = new LinkedHashSet<>(brandDomains);
        BufferedReader reader = new BufferedReader(source);
        String line;
        while ((line = reader.readLine()) != null) {
            line = line.split("#", 2)[0].trim();
            if (line.isEmpty()) continue;
            String[] parts = line.split(";");
            if (parts.length < 2) throw new IOException("Dữ liệu confusable không hợp lệ.");
            confusableMap.put(decode(parts[0]), decode(parts[1]));
        }
        if (confusableMap.isEmpty()) throw new IOException("Thiếu dữ liệu confusable.");
        for (String brand : this.brandDomains) brandSkeletons.put(brand, skeleton(brand));
    }

    private static String decode(String values) {
        StringBuilder out = new StringBuilder();
        if (values.trim().isEmpty()) return "";
        for (String value : values.trim().split("\\s+")) out.appendCodePoint(Integer.parseInt(value, 16));
        return out.toString();
    }

    public String skeleton(String hostname) {
        String nfd = Normalizer.normalize(hostname.toLowerCase(Locale.ROOT), Normalizer.Form.NFD);
        StringBuilder result = new StringBuilder();
        nfd.codePoints().forEach(cp -> {
            String ch = new String(Character.toChars(cp));
            result.append(confusableMap.getOrDefault(ch, ch));
        });
        return Normalizer.normalize(result, Normalizer.Form.NFD);
    }

    public List<Finding> detect(String hostname) {
        String unicode = new UnicodeDetector().toUnicode(hostname);
        List<Finding> findings = new ArrayList<>();
        if (brandDomains.contains(unicode) || unicode.codePoints().allMatch(cp -> cp < 128)) return findings;
        String value = skeleton(unicode);
        for (Map.Entry<String, String> entry : brandSkeletons.entrySet()) {
            if (!value.equals(entry.getValue())) continue;
            for (String label : unicode.split("\\.")) {
                int offset = 0;
                int[] cps = label.codePoints().toArray();
                for (int cp : cps) {
                    String ch = new String(Character.toChars(cp));
                    if (cp > 127 && !skeleton(ch).equals(Normalizer.normalize(ch, Normalizer.Form.NFD))) {
                        findings.add(new Finding("UNICODE_CONFUSABLE", "HIGH_SUSPICION", label, ch,
                                String.format(Locale.ROOT, "U+%04X", cp), offset, entry.getKey(),
                                "Ký tự Unicode (" + Character.UnicodeScript.of(cp).name() + ") có hình dạng dễ nhầm với tên miền được bảo vệ."));
                    }
                    offset++;
                }
            }
            if (findings.isEmpty()) findings.add(new Finding("UNICODE_CONFUSABLE", "HIGH_SUSPICION", unicode, null, null, -1, entry.getKey(), "Tên miền có skeleton trùng tên miền được bảo vệ."));
        }
        return findings;
    }
}
