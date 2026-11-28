package com.team.safescan.data.local;

import android.content.ContentValues;
import android.database.Cursor;
import android.database.sqlite.SQLiteDatabase;
import com.team.safescan.domain.model.*;
import com.team.safescan.util.UrlRedactor;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

public final class ScanDao {
    private final DatabaseHelper dbHelper;
    private final FindingDao findingDao;

    public ScanDao(DatabaseHelper dbHelper) {
        this.dbHelper = dbHelper;
        this.findingDao = new FindingDao(dbHelper);
    }

    public void upsert(ScanReport report) {
        SQLiteDatabase db = dbHelper.getWritableDatabase();
        db.beginTransaction();
        try {
            String id = report.getReportId();
            ContentValues values = new ContentValues();
            values.put("id", id);
            values.put("created_at", millis(report.getCreatedAt()));
            values.put("input_source", report.getInputSource().name());
            values.put("display_url", UrlRedactor.redact(report.getDisplayUrl()));
            values.put("hostname", UrlRedactor.safeHost(report.getHostname()));
            values.put("registered_domain", UrlRedactor.safeHost(report.getRegisteredDomain()));
            values.put("offline_status", report.getOfflineStatus().name());
            values.put("online_status", report.getOnlineStatus().name());
            OnlineAnalysisResult online = report.getOnlineResult();
            if (online == null || online.getCheckedAt() == null) values.putNull("online_checked_at");
            else {
                try { values.put("online_checked_at", millis(online.getCheckedAt())); }
                catch (java.time.format.DateTimeParseException e) { values.putNull("online_checked_at"); }
            }
            values.put("sync_status", report.getSyncStatus().name());
            values.put("updated_at", millis(report.getUpdatedAt()));
            values.put("recommended_action", report.getRecommendedAction());
            values.put("online_payload", OnlineResultCodec.encode(online));
            // UPDATE rather than REPLACE: keep the parent row and cascade semantics intact.
            try (Cursor old = db.query("scan_history", null, "id = ?", new String[]{id}, null, null, null)) {
                if (!old.moveToFirst()) db.insertOrThrow("scan_history", null, values);
                else if (!sameRow(old, values)) db.update("scan_history", values, "id = ?", new String[]{id});
            }
            findingDao.replaceForReport(db, id, report.getFindings());
            db.setTransactionSuccessful();
        } finally { db.endTransaction(); }
    }

    public ScanReport findById(String id) {
        List<ScanReport> rows = read("id = ?", new String[]{id});
        return rows.isEmpty() ? null : rows.get(0);
    }

    public List<ScanReport> getAll() { return read(null, null); }
    public List<ScanReport> getPending() { return read("sync_status = ?", new String[]{SyncStatus.PENDING.name()}); }

    private List<ScanReport> read(String where, String[] args) {
        SQLiteDatabase db = dbHelper.getReadableDatabase();
        List<ScanReport> rows = new ArrayList<>();
        try (Cursor c = db.query("scan_history", null, where, args, null, null, "created_at DESC, rowid DESC")) {
            while (c.moveToNext()) {
                String id = str(c,"id");
                OnlineStatus onlineStatus = OnlineStatus.valueOf(str(c,"online_status"));
                OnlineAnalysisResult online = OnlineResultCodec.decode(id, onlineStatus,
                        str(c,"online_payload"), c.isNull(c.getColumnIndexOrThrow("online_checked_at"))
                                ? null : iso(c,"online_checked_at"));
                rows.add(new ScanReport(id, iso(c,"created_at"), str(c,"display_url"), str(c,"hostname"),
                        str(c,"registered_domain"), OfflineStatus.valueOf(str(c,"offline_status")), onlineStatus,
                        findingDao.getByReportId(db,id), str(c,"recommended_action"), SyncStatus.valueOf(str(c,"sync_status")),
                        InputSource.valueOf(str(c,"input_source")), iso(c,"updated_at"), online));
            }
        }
        return rows;
    }

    public void delete(String id) { dbHelper.getWritableDatabase().delete("scan_history", "id = ?", new String[]{id}); }
    public void deleteAll() { dbHelper.getWritableDatabase().delete("scan_history", null, null); }
    public void updateSyncStatus(String id, SyncStatus status) {
        ContentValues values = new ContentValues();
        values.put("sync_status",status.name());
        values.put("updated_at",System.currentTimeMillis());
        dbHelper.getWritableDatabase().update("scan_history",values,"id = ?",new String[]{id});
    }
    private static boolean sameRow(Cursor c, ContentValues values) {
        for (java.util.Map.Entry<String,Object> entry : values.valueSet()) {
            String stored = str(c, entry.getKey());
            String expected = entry.getValue() == null ? null : entry.getValue().toString();
            if (!java.util.Objects.equals(stored, expected)) return false;
        }
        return true;
    }
    private static String str(Cursor c,String key) { return c.getString(c.getColumnIndexOrThrow(key)); }
    private static String iso(Cursor c,String key) { return Instant.ofEpochMilli(c.getLong(c.getColumnIndexOrThrow(key))).toString(); }
    private static long millis(String s) { return Instant.parse(s).toEpochMilli(); }
}
