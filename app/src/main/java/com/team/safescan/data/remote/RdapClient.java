package com.team.safescan.data.remote;

import com.team.safescan.domain.analysis.RiskAnalyzer;
import com.team.safescan.domain.model.RdapResult;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.net.HttpURLConnection;
import java.net.IDN;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;

import javax.net.ssl.HttpsURLConnection;

/**
 * Client tra cứu thông tin đăng ký tên miền qua giao thức RDAP (bắt buộc HTTPS qua mọi redirect).
 */
public final class RdapClient {

    private static final String RDAP_BOOTSTRAP_URL = "https://rdap.org/domain/";
    private static final int TOTAL_DEADLINE_MS = 8000;
    private static final int PER_HOP_TIMEOUT_MS = 5000;
    private static final int MAX_REDIRECTS = 5;

    public RdapResult lookup(String registeredDomain) {
        if (registeredDomain == null || registeredDomain.trim().isEmpty()) {
            return new RdapResult(
                    RiskAnalyzer.RDAP_NOT_CHECKED,
                    null,
                    null,
                    null,
                    Collections.emptyList()
            );
        }

        String asciiDomain;
        try {
            asciiDomain = IDN.toASCII(registeredDomain.trim().toLowerCase(Locale.ROOT));
        } catch (IllegalArgumentException e) {
            return errorResult();
        }

        long deadlineMs = System.currentTimeMillis() + TOTAL_DEADLINE_MS;
        String currentUrl = RDAP_BOOTSTRAP_URL + asciiDomain;

        for (int hop = 0; hop <= MAX_REDIRECTS; hop++) {
            int remainingMs = (int) (deadlineMs - System.currentTimeMillis());
            if (remainingMs <= 0) {
                return errorResult();
            }

            HttpsURLConnection conn = null;
            try {
                URL url = new URL(currentUrl);
                if (!"https".equalsIgnoreCase(url.getProtocol())) {
                    return errorResult();
                }

                int timeout = Math.min(PER_HOP_TIMEOUT_MS, remainingMs);
                conn = (HttpsURLConnection) url.openConnection();
                conn.setRequestMethod("GET");
                conn.setInstanceFollowRedirects(false);
                conn.setConnectTimeout(timeout);
                conn.setReadTimeout(timeout);
                conn.setRequestProperty("Accept", "application/rdap+json, application/json");
                conn.setRequestProperty("User-Agent", "SafeScan-Android/1.0");

                int code = conn.getResponseCode();
                if (code == HttpURLConnection.HTTP_MOVED_PERM
                        || code == HttpURLConnection.HTTP_MOVED_TEMP
                        || code == 303
                        || code == 307
                        || code == 308) {
                    String location = conn.getHeaderField("Location");
                    if (location == null || location.trim().isEmpty()) {
                        return errorResult();
                    }
                    URL nextUrl = new URL(url, location.trim());
                    // Chặn hạ cấp HTTPS -> HTTP hoặc giao thức lạ khi redirect
                    if (!"https".equalsIgnoreCase(nextUrl.getProtocol())
                            || nextUrl.getHost() == null
                            || nextUrl.getHost().isEmpty()) {
                        return errorResult();
                    }
                    currentUrl = nextUrl.toString();
                    continue;
                }

                if (code == 200) {
                    String body = readStream(conn.getInputStream());
                    if (body == null || body.trim().isEmpty()) {
                        return errorResult();
                    }
                    return parseResponse(new JSONObject(body));
                }

                if (code == 404 || code == 400) {
                    return new RdapResult(
                            RiskAnalyzer.RDAP_UNSUPPORTED_TLD,
                            null,
                            null,
                            null,
                            Collections.emptyList()
                    );
                }

                return errorResult();
            } catch (IOException | JSONException | ClassCastException e) {
                return errorResult();
            } finally {
                if (conn != null) {
                    conn.disconnect();
                }
            }
        }
        return errorResult();
    }

    public RdapResult parseResponse(JSONObject json) {
        if (json == null || json.length() == 0) {
            return errorResult();
        }

        // 1. JSON đã được Backend Proxy chuẩn hóa
        if (json.has("status") && json.opt("status") instanceof String) {
            String rawStatus = json.optString("status", "").trim();
            if (rawStatus.isEmpty()) {
                return errorResult();
            }
            String registrar = json.isNull("registrar") ? null : json.optString("registrar", null);
            String registeredAt = json.isNull("registeredAt") ? null : json.optString("registeredAt", null);
            String updatedAt = json.isNull("updatedAt") ? null : json.optString("updatedAt", null);
            List<String> domainStatuses = extractStringArray(json.optJSONArray("domainStatuses"));
            return new RdapResult(rawStatus, registrar, registeredAt, updatedAt, domainStatuses);
        }

        // 2. JSON chuẩn RFC 7483 từ máy chủ RDAP: kiểm tra có trường đặc trưng RDAP
        boolean hasRdapFields = json.has("events")
                || json.has("entities")
                || json.has("ldhName")
                || "domain".equalsIgnoreCase(json.optString("objectClassName", ""));
        if (!hasRdapFields) {
            return errorResult();
        }

        String registeredAt = null;
        String updatedAt = null;
        JSONArray events = json.optJSONArray("events");
        if (events != null) {
            for (int i = 0; i < events.length(); i++) {
                JSONObject ev = events.optJSONObject(i);
                if (ev == null) continue;
                String action = ev.optString("eventAction", "").toLowerCase(Locale.ROOT);
                String date = ev.optString("eventDate", "").trim();
                if (date.isEmpty()) continue;

                if ("registration".equals(action)) {
                    registeredAt = date;
                } else if ("last changed".equals(action)
                        || "last update of rdap database".equals(action)) {
                    if (updatedAt == null) {
                        updatedAt = date;
                    }
                }
            }
        }

        String registrar = extractRegistrar(json.optJSONArray("entities"));
        List<String> statuses = extractStringArray(json.optJSONArray("status"));

        return new RdapResult(
                RiskAnalyzer.RDAP_AVAILABLE,
                registrar,
                registeredAt,
                updatedAt,
                statuses
        );
    }

    private static String extractRegistrar(JSONArray entities) {
        if (entities == null) return null;
        for (int i = 0; i < entities.length(); i++) {
            JSONObject entity = entities.optJSONObject(i);
            if (entity == null) continue;

            JSONArray roles = entity.optJSONArray("roles");
            boolean isRegistrar = false;
            if (roles != null) {
                for (int r = 0; r < roles.length(); r++) {
                    if ("registrar".equalsIgnoreCase(roles.optString(r))) {
                        isRegistrar = true;
                        break;
                    }
                }
            }
            if (!isRegistrar) continue;

            JSONArray vcard = entity.optJSONArray("vcardArray");
            if (vcard != null && vcard.length() >= 2) {
                JSONArray props = vcard.optJSONArray(1);
                if (props != null) {
                    for (int p = 0; p < props.length(); p++) {
                        JSONArray prop = props.optJSONArray(p);
                        if (prop != null && prop.length() >= 4
                                && "fn".equalsIgnoreCase(prop.optString(0))) {
                            String name = prop.optString(3, "").trim();
                            if (!name.isEmpty()) {
                                return name;
                            }
                        }
                    }
                }
            }
        }
        return null;
    }

    private static List<String> extractStringArray(JSONArray arr) {
        if (arr == null) {
            return Collections.emptyList();
        }
        List<String> list = new ArrayList<>();
        for (int i = 0; i < arr.length(); i++) {
            String st = arr.optString(i, "").trim();
            if (!st.isEmpty()) {
                list.add(st);
            }
        }
        return list;
    }

    private static RdapResult errorResult() {
        return new RdapResult(
                RiskAnalyzer.RDAP_ERROR,
                null,
                null,
                null,
                Collections.emptyList()
        );
    }

    private static String readStream(InputStream stream) throws IOException {
        if (stream == null) return "";
        StringBuilder sb = new StringBuilder();
        try (BufferedReader reader = new BufferedReader(new InputStreamReader(stream, StandardCharsets.UTF_8))) {
            String line;
            while ((line = reader.readLine()) != null) {
                sb.append(line);
            }
        }
        return sb.toString();
    }
}