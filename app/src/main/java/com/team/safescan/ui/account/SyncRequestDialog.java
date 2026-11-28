package com.team.safescan.ui.account;

import android.app.Activity;
import android.content.Intent;
import android.os.Handler;
import android.os.Looper;
import android.widget.Toast;
import androidx.appcompat.app.AlertDialog;
import com.team.safescan.R;
import com.team.safescan.data.repository.ScanRepository;
import com.team.safescan.domain.model.ScanReport;

/** Shared F5 UI entry point for a user-initiated upload of one saved result. */
public final class SyncRequestDialog {
    private final Activity activity;
    private final ScanRepository repository;
    private final Handler main = new Handler(Looper.getMainLooper());
    private AlertDialog dialog;
    private long generation;
    private boolean closed;
    private boolean busy;

    public SyncRequestDialog(Activity activity) {
        this.activity = activity;
        this.repository = ScanRepository.getInstance(activity);
    }

    /** Call on the main thread, after the report has been saved locally. */
    public void request(String reportId) {
        if (closed || activity.isFinishing() || activity.isDestroyed() || busy) return;
        dismiss();
        long token = generation;
        if (reportId == null || reportId.trim().isEmpty()) {
            toast(R.string.ss_sync_error);
            return;
        }
        String uid = repository.currentUid();
        if (uid == null) {
            dialog = new AlertDialog.Builder(activity)
                    .setTitle(R.string.ss_sync_login_title)
                    .setMessage(R.string.ss_sync_login_message)
                    .setNegativeButton(R.string.ss_sync_later, null)
                    .setPositiveButton(R.string.ss_sign_in, (d, w) -> {
                        if (active(token)) activity.startActivity(new Intent(activity, LoginActivity.class));
                    }).show();
        } else if (!repository.isSyncEnabled()) {
            dialog = new AlertDialog.Builder(activity)
                    .setTitle(R.string.ss_sync_enable_title)
                    .setMessage(R.string.ss_sync_enable_message)
                    .setNegativeButton(R.string.ss_sync_later, null)
                    .setPositiveButton(R.string.ss_sync_enable_action, (d, w) -> enable(uid, reportId, token))
                    .show();
        } else {
            confirm(uid, reportId, token);
        }
    }

    private void enable(String uid, String reportId, long token) {
        if (!active(token)) return;
        busy = true;
        repository.execute(() -> {
            try {
                // Bind the permission to the account that approved this dialog.
                repository.enableSyncForUser(uid);
                main.post(() -> {
                    if (!active(token)) return;
                    busy = false;
                    if (uid.equals(repository.currentUid()) && repository.isSyncEnabled()) {
                        confirm(uid, reportId, token);
                    } else toast(R.string.ss_sync_error);
                });
            } catch (RuntimeException ex) {
                fail(token);
            }
        });
    }

    private void confirm(String uid, String reportId, long token) {
        if (!active(token)) return;
        dialog = new AlertDialog.Builder(activity)
                .setTitle(R.string.ss_sync_confirm_title)
                .setMessage(R.string.ss_sync_one_confirm)
                .setNegativeButton(R.string.ss_cancel, null)
                .setPositiveButton(R.string.ss_sync_one, (d, w) -> submit(uid, reportId, token))
                .show();
    }

    private void submit(String uid, String reportId, long token) {
        if (!active(token)) return;
        busy = true;
        repository.execute(() -> {
            try {
                repository.syncSelectedForUser(reportId, uid);
                ScanReport report = repository.findById(reportId);
                if (!uid.equals(repository.currentUid()) || report == null
                        || (!repository.pendingForCurrentUser(report) && !repository.syncedForCurrentUser(report))) {
                    throw new IllegalStateException("Sync request not accepted");
                }
                main.post(() -> {
                    if (!active(token)) return;
                    busy = false;
                    if (uid.equals(repository.currentUid())) toast(R.string.ss_sync_requested);
                    else toast(R.string.ss_sync_error);
                });
            } catch (RuntimeException ex) {
                fail(token);
            }
        });
    }

    private void fail(long token) {
        main.post(() -> {
            if (!active(token)) return;
            busy = false;
            toast(R.string.ss_sync_error);
        });
    }

    private boolean active(long token) {
        return !closed && token == generation && !activity.isFinishing() && !activity.isDestroyed();
    }

    private void toast(int text) {
        Toast.makeText(activity, text, Toast.LENGTH_LONG).show();
    }

    /** Dismiss stale UI when leaving the screen. Already confirmed operations continue. */
    public void dismiss() {
        generation++;
        busy = false;
        if (dialog != null) dialog.dismiss();
        dialog = null;
    }

    public void close() {
        dismiss();
        closed = true;
    }
}
