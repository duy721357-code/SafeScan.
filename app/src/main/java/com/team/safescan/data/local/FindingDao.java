package com.team.safescan.data.local;

import android.content.ContentValues;
import android.database.Cursor;
import android.database.sqlite.SQLiteDatabase;
import com.team.safescan.domain.model.Finding;
import com.team.safescan.util.UrlRedactor;
import org.json.JSONException;
import org.json.JSONObject;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

public final class FindingDao {
    private final DatabaseHelper dbHelper;
    public FindingDao(DatabaseHelper dbHelper) { this.dbHelper = dbHelper; }

    public void replaceForReport(String reportId, List<Finding> findings) {
        SQLiteDatabase db = dbHelper.getWritableDatabase();
        db.beginTransaction();
        try {
            replaceForReport(db, reportId, findings);
            db.setTransactionSuccessful();
        } finally { db.endTransaction(); }
    }

    void replaceForReport(SQLiteDatabase db, String reportId, List<Finding> findings) {
        if (sameFindings(db, reportId, findings)) return;
        db.delete("scan_findings", "scan_id = ?", new String[]{reportId});
        for (Finding f : findings) {
            ContentValues values = new ContentValues();
            values.put("id", UUID.randomUUID().toString());
            values.put("scan_id", reportId);
            values.put("rule_code", f.getRuleCode());
            values.put("severity", f.getSeverity());
            values.put("evidence_json", encode(f));
            db.insertOrThrow("scan_findings", null, values);
        }
    }

    private static boolean sameFindings(SQLiteDatabase db, String reportId, List<Finding> findings) {
        try (Cursor cursor = db.query("scan_findings", null, "scan_id = ?", new String[]{reportId}, null, null, "rowid ASC")) {
            int index = 0;
            while (cursor.moveToNext()) {
                if (index >= findings.size()) return false;
                Finding f = findings.get(index++);
                if (!java.util.Objects.equals(f.getRuleCode(), str(cursor, "rule_code"))
                        || !java.util.Objects.equals(f.getSeverity(), str(cursor, "severity"))
                        || !encode(f).equals(str(cursor, "evidence_json"))) return false;
            }
            return index == findings.size();
        }
    }

    private static String encode(Finding f) {
        try {
            JSONObject json = new JSONObject();
            json.put("hostLabel", UrlRedactor.safeHost(f.getHostLabel()));
            String character = f.getCharacter();
            json.put("character", character != null && character.codePointCount(0, character.length()) == 1 ? character : null);
            String cp = f.getCodePoint();
            json.put("codePoint", cp != null && cp.matches("U\\+[0-9A-Fa-f]{4,6}") ? cp : null);
            json.put("offsetCodePoints", f.getOffsetCodePoints());
            json.put("comparedTo", UrlRedactor.safeHost(f.getComparedTo()));
            // Only known detector messages are persisted; never persist arbitrary API text or URL input.
            json.put("messageVi", safeMessage(f));
            return json.toString();
        } catch (JSONException e) { throw new IllegalStateException("Không thể lưu bằng chứng.", e); }
    }

    private static String safeMessage(Finding f) {
        switch (f.getRuleCode()) {
            case "USERINFO_HOST": return "URL có phần userinfo trước dấu @; tên miền thật nằm sau dấu @.";
            case "UNICODE_CONFUSABLE": return "Ký tự Unicode có hình dạng dễ nhầm với tên miền được bảo vệ.";
            case "LOOKALIKE_DIGIT": return "Chữ số có hình dạng dễ nhầm với chữ cái trong tên miền thương hiệu.";
            case "LOOKALIKE_TYPO":
                if ("Tên miền có chữ số dễ nhầm với chữ cái, kết hợp với một lỗi chính tả hoặc đảo ký tự.".equals(f.getMessageVi())) return f.getMessageVi();
                return "Tên miền có dấu hiệu gần giống tên miền thương hiệu.";
            case "MISLEADING_SUBDOMAIN": return "Tên miền thương hiệu xuất hiện trong phần tên miền không thuộc thương hiệu.";
            default: return "Phát hiện dấu hiệu bất thường theo quy tắc phân tích.";
        }
    }

    public List<Finding> getByReportId(String reportId) {
        return getByReportId(dbHelper.getReadableDatabase(), reportId);
    }

    List<Finding> getByReportId(SQLiteDatabase db, String reportId) {
        List<Finding> result = new ArrayList<>();
        try (Cursor cursor = db.query("scan_findings", null, "scan_id = ?", new String[]{reportId}, null, null, "rowid ASC")) {
            while (cursor.moveToNext()) {
                try {
                    JSONObject json = new JSONObject(str(cursor,"evidence_json"));
                    result.add(new Finding(str(cursor,"rule_code"), str(cursor,"severity"), nullable(json,"hostLabel"),
                            nullable(json,"character"), nullable(json,"codePoint"), json.optInt("offsetCodePoints",-1),
                            nullable(json,"comparedTo"), nullable(json,"messageVi")));
                } catch (JSONException e) { throw new IllegalStateException("Dữ liệu bằng chứng không hợp lệ.", e); }
            }
        }
        return result;
    }

    public void deleteByReportId(String reportId) {
        dbHelper.getWritableDatabase().delete("scan_findings", "scan_id = ?", new String[]{reportId});
    }

    private static String str(Cursor c, String column) { return c.getString(c.getColumnIndexOrThrow(column)); }
    private static String nullable(JSONObject j, String key) { return j.isNull(key) ? null : j.optString(key, null); }
}
