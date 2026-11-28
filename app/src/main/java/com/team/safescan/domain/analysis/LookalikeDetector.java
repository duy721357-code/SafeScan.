package com.team.safescan.domain.analysis;

import com.team.safescan.domain.model.Finding;
import java.util.*;

public final class LookalikeDetector {
    private final Set<String> brandDomains;

    public LookalikeDetector(Set<String> brandDomains) { this.brandDomains = new LinkedHashSet<>(brandDomains); }

    public List<Finding> detect(String hostname, String registeredDomain) {
        List<Finding> findings = new ArrayList<>();
        if (registeredDomain == null || brandDomains.contains(registeredDomain)) return findings;
        for (String brand : brandDomains) {
            if (hostname.split("\\.").length > 2 && ("." + hostname + ".").contains("." + brand + ".")) {
                findings.add(finding("MISLEADING_SUBDOMAIN", hostname, brand, "Tên miền thương hiệu xuất hiện trong phần tên miền không thuộc thương hiệu."));
            }
            String candidate = registeredDomain.split("\\.")[0];
            String target = brand.split("\\.")[0];
            String suffix = registeredDomain.substring(candidate.length());
            String brandSuffix = brand.substring(target.length());
            if (!candidate.matches("[a-z0-9-]+") || !suffix.equals(brandSuffix) || candidate.equals(target)) continue;
            if (digitMatch(candidate, target)) {
                for (int i=0; i<candidate.length(); i++) {
                    char ch = candidate.charAt(i);
                    if (ch != target.charAt(i)) findings.add(new Finding("LOOKALIKE_DIGIT", "HIGH_SUSPICION", candidate, String.valueOf(ch), String.format(Locale.ROOT,"U+%04X",(int)ch), i, brand,"Chữ số có hình dạng dễ nhầm với chữ cái trong tên miền thương hiệu."));
                }
            } else if (target.length() >= 5 && oneEdit(candidate, target)) {
                findings.add(finding("LOOKALIKE_TYPO", candidate, brand, "Tên miền chỉ khác một thao tác sửa hoặc đảo hai ký tự so với tên miền thương hiệu."));
            } else if (target.length() >= 5 && combinedDigitTypo(candidate, target)) {
                findings.add(finding("LOOKALIKE_TYPO", candidate, brand,
                        "Tên miền có chữ số dễ nhầm với chữ cái, kết hợp với một lỗi chính tả hoặc đảo ký tự."));
            }
        }
        return findings;
    }

    private static Finding finding(String rule, String label, String brand, String message) {
        return new Finding(rule, "MEDIUM_SUSPICION", label, null, null, -1, brand, message);
    }

    private static boolean digitMatch(String candidate, String target) {
        if (candidate.length() != target.length()) return false;
        for (int i = 0; i < candidate.length(); i++) {
            char c = candidate.charAt(i), t = target.charAt(i);
            if (c != t && !(c == '0' && t == 'o') && !(c == '1' && (t == 'l' || t == 'i'))) return false;
        }
        return !candidate.equals(target);
    }

    private static boolean combinedDigitTypo(String candidate, String target) {
        if (candidate.indexOf('0') < 0 && candidate.indexOf('1') < 0) return false;
        // Compare each supported interpretation of 1 without broadening the edit threshold.
        String normalized = candidate.replace('0', 'o');
        return oneEdit(normalized.replace('1', 'l'), target)
                || oneEdit(normalized.replace('1', 'i'), target);
    }

    private static boolean oneEdit(String a, String b) {
        if (Math.abs(a.length()-b.length()) > 1 || a.equals(b)) return false;
        if (a.length() == b.length()) {
            int first=-1, second=-1;
            for (int i=0;i<a.length();i++) if(a.charAt(i)!=b.charAt(i)) {
                if(first<0) first=i; else if(second<0) second=i; else return false;
            }
            return second<0 || (second==first+1 && a.charAt(first)==b.charAt(second) && a.charAt(second)==b.charAt(first));
        }
        String shorter = a.length()<b.length()?a:b, longer=a.length()<b.length()?b:a;
        int i=0; while(i<shorter.length() && shorter.charAt(i)==longer.charAt(i)) i++;
        return shorter.substring(i).equals(longer.substring(i+1));
    }
}
