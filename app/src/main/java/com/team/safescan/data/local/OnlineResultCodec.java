package com.team.safescan.data.local;

import com.team.safescan.domain.model.*;
import org.json.*;
import java.util.*;

/** Store only structured report metadata, never the queried URL or raw response. */
final class OnlineResultCodec {
    private OnlineResultCodec() { }
    static String encode(OnlineAnalysisResult result) {
        if (result == null) return null;
        try {
            JSONObject j = new JSONObject();
            j.put("provider", plain(result.getProvider()));
            j.put("threatTypes", array(result.getThreatTypes()));
            RdapResult rdap = result.getRdapResult();
            if (rdap != null) {
                JSONObject r = new JSONObject();
                r.put("status", plain(rdap.getStatus()));
                r.put("registrar", plain(rdap.getRegistrar()));
                r.put("registeredAt", date(rdap.getRegisteredAt()));
                r.put("updatedAt", date(rdap.getUpdatedAt()));
                r.put("domainStatuses", array(rdap.getDomainStatuses()));
                j.put("rdap", r);
            }
            return j.toString();
        } catch (JSONException e) { throw new IllegalStateException("Không thể lưu thông tin kiểm tra.", e); }
    }
    static OnlineAnalysisResult decode(String id, OnlineStatus status, String payload, String checkedAt) {
        if (payload != null) {
            try {
                JSONObject j = new JSONObject(payload);
                JSONObject r = j.optJSONObject("rdap");
                RdapResult rdap = r == null || nullable(r,"status") == null ? null : new RdapResult(
                    nullable(r,"status"), nullable(r,"registrar"), nullable(r,"registeredAt"),
                    nullable(r,"updatedAt"), list(r.optJSONArray("domainStatuses")));
                return new OnlineAnalysisResult(id,status,nullable(j,"provider"),list(j.optJSONArray("threatTypes")),checkedAt,null,rdap);
            } catch (JSONException ignored) { }
        }
        return new OnlineAnalysisResult(id,status,null,Collections.emptyList(),checkedAt,null,null);
    }
    private static String plain(String s) {
        if (s == null || s.length() > 256 || s.codePoints().anyMatch(Character::isISOControl)
                || s.matches(".*[/@?#=&\\\\].*")) return null;
        return s;
    }
    private static String date(String s) {
        if (s == null) return null;
        try { return java.time.Instant.parse(s).toString(); }
        catch (RuntimeException e) { try { return java.time.LocalDate.parse(s).toString(); } catch (RuntimeException ignored) { return null; } }
    }
    private static JSONArray array(List<String> values) {
        JSONArray a = new JSONArray();
        if (values != null) for (String value : values) {
            if (a.length() >= 100) break;
            String v = plain(value); if (v != null) a.put(v);
        }
        return a;
    }
    private static List<String> list(JSONArray a) {
        List<String> out = new ArrayList<>();
        if (a != null) for (int i=0; i<a.length(); i++) { String v=plain(a.optString(i,null)); if (v != null) out.add(v); }
        return out;
    }
    private static String nullable(JSONObject j,String k) { return j.isNull(k) ? null : j.optString(k,null); }
}
