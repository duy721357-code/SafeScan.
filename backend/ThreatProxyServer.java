import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.HttpTimeoutException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Backend Proxy cho SafeScan (F3 - Threat Intelligence).
 * Nhận URL từ Android App -> Gọi Google Safe Browsing V5 -> Trả JSON chuẩn hóa.
 */
public final class ThreatProxyServer {

    private static final int PORT = 8080;
    private static final String PROVIDER_NAME = "Google Safe Browsing V5";
    private static final String GSB_V5_ENDPOINT = "https://safebrowsing.googleapis.com/v5/urls:search";

    // Khuyến nghị cấu hình qua biến môi trường SAFE_BROWSING_API_KEY,
    // hoặc điền tạm API Key Google Safe Browsing vào đây khi chạy test nội bộ.
    private static final String FALLBACK_API_KEY = "YOUR_GOOGLE_SAFE_BROWSING_API_KEY";

    private final String apiKey;
    private final HttpClient httpClient;
    private final ExecutorService workerPool;

    public ThreatProxyServer(String apiKey) {
        this.apiKey = apiKey != null ? apiKey.trim() : "";
        this.workerPool = Executors.newFixedThreadPool(16);
        this.httpClient = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(5))
                .executor(workerPool)
                .build();
    }

    public static void main(String[] args) throws IOException {
        String envKey = System.getenv("SAFE_BROWSING_API_KEY");
        String resolvedKey = (envKey != null && !envKey.isBlank()) ? envKey : FALLBACK_API_KEY;

        ThreatProxyServer proxy = new ThreatProxyServer(resolvedKey);
        proxy.start();
    }

    public void start() throws IOException {
        HttpServer server = HttpServer.create(new InetSocketAddress(PORT), 0);
        server.setExecutor(workerPool);

        server.createContext("/health", this::handleHealth);
        server.createContext("/api/v1/threat-check", this::handleThreatCheck);

        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            System.out.println("Đang dừng ThreatProxyServer...");
            server.stop(1);
            workerPool.shutdownNow();
        }));

        server.start();
        System.out.println("====================================================");
        System.out.println("SafeScan Threat Proxy đang chạy tại cổng: " + PORT);
        System.out.println("- Health check : http://localhost:" + PORT + "/health");
        System.out.println("- Android Emu  : http://10.0.2.2:" + PORT + "/api/v1/threat-check");
        if (apiKey.isEmpty() || apiKey.contains("YOUR_GOOGLE_SAFE_BROWSING_API_KEY")) {
            System.out.println("[CẢNH BÁO] Chưa cấu hình Google Safe Browsing API Key!");
        }
        System.out.println("====================================================");
    }

    private void handleHealth(HttpExchange exchange) throws IOException {
        if (!"GET".equalsIgnoreCase(exchange.getRequestMethod())) {
            sendJson(exchange, 405, "{\"error\":\"METHOD_NOT_ALLOWED\"}");
            return;
        }
        sendJson(exchange, 200, "{\"status\":\"OK\",\"provider\":\"" + PROVIDER_NAME + "\"}");
    }

    private void handleThreatCheck(HttpExchange exchange) throws IOException {
        if (!"POST".equalsIgnoreCase(exchange.getRequestMethod())) {
            sendJson(exchange, 405, buildErrorResponse("API_ERROR", "METHOD_NOT_ALLOWED"));
            return;
        }

        if (apiKey.isEmpty() || apiKey.contains("YOUR_GOOGLE_SAFE_BROWSING_API_KEY")) {
            sendJson(exchange, 500, buildErrorResponse("API_ERROR", "MISSING_SERVER_API_KEY"));
            return;
        }

        String requestBody;
        try (InputStream is = exchange.getRequestBody()) {
            requestBody = new String(is.readAllBytes(), StandardCharsets.UTF_8);
        }

        String targetUrl = extractJsonString(requestBody, "url");
        if (targetUrl == null || targetUrl.isBlank() || !isValidHttpUrl(targetUrl)) {
            sendJson(exchange, 400, buildErrorResponse("API_ERROR", "INVALID_URL"));
            return;
        }

        try {
            String encodedKey = URLEncoder.encode(apiKey, StandardCharsets.UTF_8);
            String encodedUrl = URLEncoder.encode(targetUrl.trim(), StandardCharsets.UTF_8);
            URI gsbUri = URI.create(GSB_V5_ENDPOINT + "?key=" + encodedKey + "&urls=" + encodedUrl);

            HttpRequest gsbRequest = HttpRequest.newBuilder(gsbUri)
                    .timeout(Duration.ofSeconds(8))
                    .header("Accept", "application/json")
                    .GET()
                    .build();

            HttpResponse<String> gsbResponse = httpClient.send(
                    gsbRequest,
                    HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8)
            );

            int statusCode = gsbResponse.statusCode();
            String body = gsbResponse.body() != null ? gsbResponse.body() : "";

            if (statusCode >= 200 && statusCode < 300) {
                List<String> threatTypes = extractAllThreatTypes(body);
                String cacheUntil = parseCacheUntil(body);
                String status = threatTypes.isEmpty() ? "NO_KNOWN_THREAT" : "THREAT_FOUND";

                String responseJson = buildSuccessResponse(status, threatTypes, cacheUntil);
                sendJson(exchange, 200, responseJson);
            } else {
                System.err.println("[GSB V5 ERROR] HTTP " + statusCode + " -> " + body);
                sendJson(exchange, 502, buildErrorResponse("API_ERROR", "UPSTREAM_HTTP_" + statusCode));
            }
        } catch (HttpTimeoutException e) {
            sendJson(exchange, 504, buildErrorResponse("TIMEOUT", "UPSTREAM_TIMEOUT"));
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            sendJson(exchange, 500, buildErrorResponse("API_ERROR", "INTERRUPTED"));
        } catch (Exception e) {
            System.err.println("[PROXY ERROR] " + e.getMessage());
            sendJson(exchange, 502, buildErrorResponse("API_ERROR", "UPSTREAM_CONNECTION_ERROR"));
        }
    }

    private static boolean isValidHttpUrl(String url) {
        String lower = url.trim().toLowerCase();
        return lower.startsWith("http://") || lower.startsWith("https://");
    }

    private static String buildSuccessResponse(String status, List<String> threatTypes, String cacheUntil) {
        StringBuilder sb = new StringBuilder();
        sb.append("{");
        sb.append("\"status\":\"").append(escapeJson(status)).append("\",");
        sb.append("\"provider\":\"").append(escapeJson(PROVIDER_NAME)).append("\",");
        sb.append("\"threatTypes\":[");
        for (int i = 0; i < threatTypes.size(); i++) {
            if (i > 0) sb.append(",");
            sb.append("\"").append(escapeJson(threatTypes.get(i))).append("\"");
        }
        sb.append("],");
        sb.append("\"checkedAt\":\"").append(escapeJson(Instant.now().toString())).append("\"");
        if (cacheUntil != null && !cacheUntil.isEmpty()) {
            sb.append(",\"cacheUntil\":\"").append(escapeJson(cacheUntil)).append("\"");
        }
        sb.append("}");
        return sb.toString();
    }

    private static String buildErrorResponse(String status, String errorCode) {
        return "{"
                + "\"status\":\"" + escapeJson(status) + "\","
                + "\"provider\":\"" + escapeJson(PROVIDER_NAME) + "\","
                + "\"threatTypes\":[],"
                + "\"checkedAt\":\"" + escapeJson(Instant.now().toString()) + "\","
                + "\"errorCode\":\"" + escapeJson(errorCode) + "\""
                + "}";
    }

    private static void sendJson(HttpExchange exchange, int statusCode, String json) throws IOException {
        byte[] bytes = json.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "application/json; charset=UTF-8");
        exchange.sendResponseHeaders(statusCode, bytes.length);
        try (OutputStream os = exchange.getResponseBody()) {
            os.write(bytes);
        }
    }

    // --- Các hàm đọc/xử lý JSON thuần JDK (không phụ thuộc thư viện ngoài) ---

    private static String extractJsonString(String json, String key) {
        if (json == null || key == null) return null;
        String pattern = "\"" + key + "\"";
        int keyIdx = json.indexOf(pattern);
        if (keyIdx < 0) return null;

        int colonIdx = json.indexOf(':', keyIdx + pattern.length());
        if (colonIdx < 0) return null;

        int startQuote = json.indexOf('"', colonIdx + 1);
        if (startQuote < 0) return null;

        StringBuilder sb = new StringBuilder();
        boolean escaped = false;
        for (int i = startQuote + 1; i < json.length(); i++) {
            char c = json.charAt(i);
            if (escaped) {
                switch (c) {
                    case '"' -> sb.append('"');
                    case '\\' -> sb.append('\\');
                    case '/' -> sb.append('/');
                    case 'n' -> sb.append('\n');
                    case 'r' -> sb.append('\r');
                    case 't' -> sb.append('\t');
                    default -> sb.append(c);
                }
                escaped = false;
            } else if (c == '\\') {
                escaped = true;
            } else if (c == '"') {
                return sb.toString();
            } else {
                sb.append(c);
            }
        }
        return null;
    }

    private static List<String> extractAllThreatTypes(String json) {
        Set<String> result = new LinkedHashSet<>();
        if (json == null || json.isBlank()) {
            return new ArrayList<>(result);
        }

        String key = "\"threatTypes\"";
        int searchFrom = 0;
        while (true) {
            int keyIdx = json.indexOf(key, searchFrom);
            if (keyIdx < 0) break;

            int bracketStart = json.indexOf('[', keyIdx + key.length());
            if (bracketStart < 0) break;

            int bracketEnd = json.indexOf(']', bracketStart + 1);
            if (bracketEnd < 0) break;

            String arrayBody = json.substring(bracketStart + 1, bracketEnd);
            String[] items = arrayBody.split(",");
            for (String item : items) {
                String cleaned = item.trim();
                if (cleaned.startsWith("\"") && cleaned.endsWith("\"") && cleaned.length() >= 2) {
                    String threat = cleaned.substring(1, cleaned.length() - 1).trim();
                    if (!threat.isEmpty()) {
                        result.add(threat);
                    }
                }
            }
            searchFrom = bracketEnd + 1;
        }
        return new ArrayList<>(result);
    }

    private static String parseCacheUntil(String json) {
        String raw = extractJsonString(json, "cacheDuration");
        if (raw == null || !raw.endsWith("s")) {
            return null;
        }
        try {
            double seconds = Double.parseDouble(raw.substring(0, raw.length() - 1));
            long wholeSeconds = Math.max(0L, (long) seconds);
            return Instant.now().plusSeconds(wholeSeconds).toString();
        } catch (NumberFormatException e) {
            return null;
        }
    }

    private static String escapeJson(String s) {
        if (s == null) return "";
        return s.replace("\\", "\\\\")
                .replace("\"", "\\\"")
                .replace("\n", "\\n")
                .replace("\r", "\\r");
    }
}