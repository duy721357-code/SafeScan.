package com.team.safescan.ui.scanner;

import android.content.Intent;
import com.team.safescan.domain.analysis.UrlParser;
import java.util.LinkedHashSet;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public final class ShareIntentHandler {
    private static final Pattern HTTP_URL = Pattern.compile("(?i)https?://[^\\s<>\"\\p{Cntrl}]+");

    public String extractUrl(Intent intent) {
        if (intent == null || !Intent.ACTION_SEND.equals(intent.getAction())) return null;
        String type = intent.getType();
        if (type == null || !type.startsWith("text/")) return null;
        CharSequence text = intent.getCharSequenceExtra(Intent.EXTRA_TEXT);
        if (text == null || text.length() > 32768) return null;
        return extractText(text.toString());
    }

    static String extractText(String text) {
        UrlParser parser = new UrlParser();
        try { parser.normalizeInput(text); return UrlParser.trimInput(text); }
        catch (IllegalArgumentException ignored) { }
        Matcher matcher = HTTP_URL.matcher(text);
        Set<String> urls = new LinkedHashSet<>();
        while (matcher.find()) {
            String candidate = matcher.group();
            try { parser.normalizeInput(candidate); urls.add(candidate); }
            catch (IllegalArgumentException ignored) { }
        }
        return urls.size() == 1 ? urls.iterator().next() : null;
    }
}
