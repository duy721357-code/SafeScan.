package com.team.safescan.data.remote;

import com.team.safescan.domain.model.OnlineAnalysisResult;
import com.team.safescan.domain.model.OnlineStatus;
import com.team.safescan.domain.model.RdapResult;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.SocketTimeoutException;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

import javax.net.ssl.HttpsURLConnection;

/**
 * Client kết nối HTTPS an toàn tới Backend Proxy (Google Safe Browsing V5).
 */
public final class ThreatApiClient {

    public static final String DEFAULT_PROVIDER = "Google Safe Browsing V5";

    private final String gatewayUrl;
    private final int connectTimeoutMs;
    private final int readTimeoutMs;
    private String cacheUntil;

    public ThreatApiClient(String gatewayUrl) {
        this(gatewayUrl, 8000, 8000);
    }

    public ThreatApiClient(String gatewayUrl, int connectTimeoutMs, int readTimeoutMs) {
        this.gatewayUrl = gatewayUrl != null ? gatewayUrl.trim() : "";
        this.connectTimeoutMs = connectTimeoutMs > 0 ? connectTimeoutMs : 8000;
        this.readTimeoutMs = readTimeoutMs > 0 ? readTimeoutMs : 8000;
        this.cacheUntil = null;
    }

    public String getCacheUntil() {
        return cacheUntil;
    }

    public JSONObject checkUrl(String rawUrl, String requestId, String registeredDomain) {
        if (gatewayUrl.isEmpty() || gatewayUrl.contains("YOUR_BACKEND_PROXY_URL")) {
            return errorJson("MISSING_GATEWAY_URL");
        }
        if (!isSecureOrLocalEmulatorUrl(gatewayUrl)) {
            return errorJson("INSECURE_HTTP_NOT_ALLOWED");
        }

        String normalizedUrl = normalizeUrl(rawUrl);
        if (normalizedUrl.isEmpty()) {
            return errorJson("EMPTY_URL");
        }

        HttpURLConnection conn = null;
        try {
            URL url = new URL(gatewayUrl);
            conn = (HttpURLConnection) url.openConnection();
            if (conn instanceof HttpsURLConnection) {
                ((HttpsURLConnection) conn).setInstanceFollowRedirects(false);
            }
            conn.setRequestMethod("POST");
            conn.setConnectTimeout(connectTimeoutMs);
            conn.setReadTimeout(readTimeoutMs);
            conn.setRequestProperty("Content-Type", "application/json; charset=UTF-8");
            conn.setRequestProperty("Accept", "application/json");
            conn.setDoOutput(true);

            String payload = buildGatewayPayload(normalizedUrl, requestId, registeredDomain);
            try (OutputStream os = conn.getOutputStream()) {
                os.write(payload.getBytes(StandardCharsets.UTF_8));
            }

            int code = conn.getResponseCode();
            if (code >= 200 && code < 300) {
                String body = readStream(conn.getInputStream());
                if (body == null || body.trim().isEmpty()) {
                    // Không chấp nhận body rỗng là an toàn
                    return errorJson("EMPTY_RESPONSE");
                }
                JSONObject json = new JSONObject(body);
                if (json.has("cacheUntil") && !json.isNull("cacheUntil")) {
                    this.cacheUntil = json.optString("cacheUntil", null);
                }
                return json;
            } else {
                return errorJson("HTTP_" + code);
            }
        } catch (SocketTimeoutException e) {
            return errorJson("TIMEOUT");
        } catch (IOException e) {
            return errorJson("NETWORK_ERROR");
        } catch (JSONException e) {
            return errorJson("PARSE_ERROR");
        } finally {
            if (conn != null) {
                conn.disconnect();
            }
        }
    }

    public OnlineAnalysisResult parseResponse(JSONObject json, String requestId) {
        String nowIso = Instant.now().toString();
        if (json == null) {
            return errorResult(requestId, OnlineStatus.API_ERROR, "NULL_RESPONSE", nowIso);
        }

        if (json.has("_error")) {
            String err = json.optString("_error", "API_ERROR");
            OnlineStatus status = "TIMEOUT".equalsIgnoreCase(err)
                    ? OnlineStatus.TIMEOUT
                    : OnlineStatus.API_ERROR;
            return errorResult(requestId, status, err, nowIso);
        }

        if (json.has("cacheUntil") && !json.isNull("cacheUntil")) {
            this.cacheUntil = json.optString("cacheUntil", null);
        }

        String provider = json.optString("provider", DEFAULT_PROVIDER);
        String checkedAt = json.optString("checkedAt", nowIso);
        String errorCode = json.isNull("errorCode") ? null : json.optString("errorCode", null);

        // 1. Phản hồi chuẩn từ Backend Proxy: bắt buộc có trường "status" hợp lệ
        if (json.has("status") && !json.isNull("status")) {
            String rawStatus = json.optString("status", "").trim();
            OnlineStatus status = parseOnlineStatus(rawStatus);
            if (status == null) {
                return errorResult(requestId, OnlineStatus.API_ERROR, "INVALID_STATUS_VALUE", checkedAt);
            }
            List<String> threats = extractStringList(json.optJSONArray("threatTypes"));
            RdapResult rdap = null;
            if (json.has("rdapResult") && !json.isNull("rdapResult")) {
                JSONObject rdapObj = json.optJSONObject("rdapResult");
                if (rdapObj != null) {
                    rdap = new RdapClient().parseResponse(rdapObj);
                }
            }
            return new OnlineAnalysisResult(
                    requestId,
                    status,
                    provider,
                    threats,
                    checkedAt,
                    errorCode,
                    rdap
            );
        }

        // 2. Phản hồi dạng Safe Browsing V5 ("threats") hoặc V4 ("matches")
        boolean hasThreatsKey = json.has("threats") && json.opt("threats") instanceof JSONArray;
        boolean hasMatchesKey = json.has("matches") && json.opt("matches") instanceof JSONArray;

        if (!hasThreatsKey && !hasMatchesKey) {
            // JSON rỗng {} hoặc sai cấu trúc -> báo API_ERROR, không bao giờ gán NO_KNOWN_THREAT
            return errorResult(requestId, OnlineStatus.API_ERROR, "INVALID_RESPONSE_SCHEMA", checkedAt);
        }

        Set<String> threats = new LinkedHashSet<>();
        if (hasThreatsKey) {
            JSONArray v5Threats = json.optJSONArray("threats");
            for (int i = 0; i < v5Threats.length(); i++) {
                JSONObject item = v5Threats.optJSONObject(i);
                if (item == null) continue;
                JSONArray types = item.optJSONArray("threatTypes");
                if (types != null) {
                    for (int j = 0; j < types.length(); j++) {
                        String t = types.optString(j, "").trim();
                        if (!t.isEmpty()) threats.add(t);
                    }
                }
            }
        }

        if (hasMatchesKey) {
            JSONArray v4Matches = json.optJSONArray("matches");
            for (int i = 0; i < v4Matches.length(); i++) {
                JSONObject match = v4Matches.optJSONObject(i);
                if (match != null) {
                    String type = match.optString("threatType", "").trim();
                    if (!type.isEmpty()) threats.add(type);
                }
            }
        }

        OnlineStatus resolvedStatus = threats.isEmpty()
                ? OnlineStatus.NO_KNOWN_THREAT
                : OnlineStatus.THREAT_FOUND;

        return new OnlineAnalysisResult(
                requestId,
                resolvedStatus,
                provider,
                new ArrayList<>(threats),
                checkedAt,
                null,
                null
        );
    }

    private static OnlineAnalysisResult errorResult(String requestId,
                                                    OnlineStatus status,
                                                    String code,
                                                    String checkedAt) {
        return new OnlineAnalysisResult(
                requestId,
                status,
                DEFAULT_PROVIDER,
                Collections.emptyList(),
                checkedAt,
                code,
                null
        );
    }

    private static boolean isSecureOrLocalEmulatorUrl(String url) {
        String lower = url.toLowerCase(Locale.ROOT);
        if (lower.startsWith("https://")) {
            return true;
        }
        return lower.startsWith("http://10.0.2.2:")
                || lower.startsWith("http://10.0.2.2/")
                || lower.startsWith("http://localhost:")
                || lower.startsWith("http://127.0.0.1:");
    }

    private static String buildGatewayPayload(String targetUrl,
                                              String requestId,
                                              String registeredDomain) throws JSONException {
        JSONObject root = new JSONObject();
        root.put("url", targetUrl);
        root.put("requestId", requestId);
        if (registeredDomain != null && !registeredDomain.trim().isEmpty()) {
            root.put("registeredDomain", registeredDomain.trim());
        }
        return root.toString();
    }

    private static OnlineStatus parseOnlineStatus(String raw) {
        if (raw == null || raw.isEmpty()) {
            return null;
        }
        try {
            return OnlineStatus.valueOf(raw.toUpperCase(Locale.ROOT));
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    private static List<String> extractStringList(JSONArray arr) {
        if (arr == null) {
            return Collections.emptyList();
        }
        List<String> list = new ArrayList<>();
        for (int i = 0; i < arr.length(); i++) {
            String val = arr.optString(i, "").trim();
            if (!val.isEmpty()) {
                list.add(val);
            }
        }
        return list;
    }

    private static String normalizeUrl(String rawInput) {
        if (rawInput == null) {
            return "";
        }
        String trimmed = rawInput.trim();
        if (trimmed.isEmpty()) {
            return "";
        }
        int hashIdx = trimmed.indexOf('#');
        if (hashIdx >= 0) {
            trimmed = trimmed.substring(0, hashIdx);
        }
        String lower = trimmed.toLowerCase(Locale.ROOT);
        if (!lower.startsWith("http://") && !lower.startsWith("https://")) {
            trimmed = "http://" + trimmed;
        }
        return trimmed;
    }

    private static JSONObject errorJson(String errorCode) {
        JSONObject obj = new JSONObject();
        try {
            obj.put("_error", errorCode);
        } catch (JSONException ignored) {
        }
        return obj;
    }

    private static String readStream(InputStream stream) throws IOException {
        if (stream == null) {
            return "";
        }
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