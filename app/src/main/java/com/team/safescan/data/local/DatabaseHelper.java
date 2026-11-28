package com.team.safescan.data.local;

import android.content.Context;
import android.database.sqlite.SQLiteDatabase;
import android.database.sqlite.SQLiteOpenHelper;

public final class DatabaseHelper extends SQLiteOpenHelper {
    private static final String DATABASE_NAME = "safescan.db";
    private static final int DATABASE_VERSION = 2;

    public DatabaseHelper(Context context) {
        this(context, DATABASE_NAME);
    }

    DatabaseHelper(Context context, String databaseName) {
        super(context.getApplicationContext(), databaseName, null, DATABASE_VERSION);
    }

    @Override public void onConfigure(SQLiteDatabase db) {
        super.onConfigure(db);
        db.setForeignKeyConstraintsEnabled(true);
    }

    @Override public void onCreate(SQLiteDatabase db) {
        db.execSQL("CREATE TABLE scan_history (id TEXT PRIMARY KEY NOT NULL, "
                + "created_at INTEGER NOT NULL, input_source TEXT NOT NULL, display_url TEXT, "
                + "hostname TEXT, registered_domain TEXT, offline_status TEXT NOT NULL, "
                + "online_status TEXT NOT NULL, online_checked_at INTEGER, sync_status TEXT NOT NULL, "
                + "updated_at INTEGER NOT NULL, recommended_action TEXT, online_payload TEXT)");
        db.execSQL("CREATE TABLE scan_findings (id TEXT PRIMARY KEY NOT NULL, scan_id TEXT NOT NULL, "
                + "rule_code TEXT NOT NULL, severity TEXT NOT NULL, evidence_json TEXT NOT NULL, "
                + "FOREIGN KEY(scan_id) REFERENCES scan_history(id) ON DELETE CASCADE)");
        db.execSQL("CREATE INDEX idx_history_created ON scan_history(created_at DESC)");
        db.execSQL("CREATE INDEX idx_findings_scan ON scan_findings(scan_id)");
    }

    @Override public void onUpgrade(SQLiteDatabase db, int oldVersion, int newVersion) {
        if (oldVersion < 2) {
            db.execSQL("ALTER TABLE scan_history ADD COLUMN recommended_action TEXT");
            db.execSQL("ALTER TABLE scan_history ADD COLUMN online_payload TEXT");
        }
    }
}
