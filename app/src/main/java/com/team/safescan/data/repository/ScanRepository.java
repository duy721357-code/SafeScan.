package com.team.safescan.data.repository;

import android.content.Context;
import android.content.SharedPreferences;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import com.google.firebase.auth.FirebaseAuth;
import com.google.firebase.auth.FirebaseUser;
import com.google.firebase.firestore.DocumentSnapshot;
import com.team.safescan.data.remote.FirebaseSyncRepository;
import java.util.HashSet;
import java.util.Map;
import java.util.function.Consumer;
import android.os.Handler;
import android.os.Looper;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArraySet;
import com.team.safescan.data.local.DatabaseHelper;
import com.team.safescan.data.local.ScanDao;
import com.team.safescan.domain.model.*;
import com.team.safescan.util.UrlRedactor;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

public final class ScanRepository implements ReportRepository {
    private static ScanRepository instance;
    private final ScanDao scanDao;
    private final Handler main = new Handler(Looper.getMainLooper());
    private final Set<Runnable> historyListeners = new CopyOnWriteArraySet<>();
    private final ExecutorService executor = Executors.newSingleThreadExecutor();

    private final SharedPreferences prefs;
    private final ConnectivityManager connectivity;
    private FirebaseSyncRepository remote;
    private final Set<String> inFlight = new HashSet<>();
    private boolean deletingCloud;
    private static final int MAX_ATTEMPTS = 3;

    private ScanRepository(Context context) {
        scanDao = new ScanDao(new DatabaseHelper(context));
        prefs = context.getSharedPreferences("safescan_sync", Context.MODE_PRIVATE);
        connectivity = (ConnectivityManager) context.getSystemService(Context.CONNECTIVITY_SERVICE);
        FirebaseAuth.getInstance().addAuthStateListener(auth -> execute(this::reconcileAccount));
        if (connectivity != null) {
            connectivity.registerDefaultNetworkCallback(new ConnectivityManager.NetworkCallback() {
                @Override public void onCapabilitiesChanged(Network network, NetworkCapabilities caps) {
                    if (caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)) execute(ScanRepository.this::retryPending);
                }
            });
        }
    }

    private FirebaseSyncRepository remote() {
        if (remote == null) remote = new FirebaseSyncRepository();
        return remote;
    }
    public String currentUid() {
        FirebaseUser user = FirebaseAuth.getInstance().getCurrentUser();
        return user == null ? null : user.getUid();
    }
    public boolean isSyncEnabled() {
        String uid = currentUid();
        return uid != null && uid.equals(prefs.getString("enabled_uid", null));
    }
    private boolean connected() {
        NetworkCapabilities caps = connectivity == null ? null : connectivity.getNetworkCapabilities(connectivity.getActiveNetwork());
        return caps != null && caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED);
    }
    private void reconcileAccount() {
        if (!isSyncEnabled()) cancelPending();
        for (ScanReport report : scanDao.getPending()) {
            if (!pendingForCurrentUser(report)) scanDao.updateSyncStatus(report.getReportId(),SyncStatus.LOCAL);
        }
        if (isSyncEnabled()) retryPending();
        notifyHistoryChanged();
    }
    // All queue changes are serialized on the existing repository executor.
    public void setSyncEnabled(boolean enabled) {
        String uid = currentUid();
        if (!enabled || uid == null || deletingCloud) {
            prefs.edit().remove("enabled_uid").apply();
            cancelPending();
        } else {
            prefs.edit().putString("enabled_uid", uid).apply();
        }
        notifyHistoryChanged();
    }
    // UI consent must apply to the account shown when the user approved it.
    public void enableSyncForUser(String expectedUid) {
        if (expectedUid == null || !expectedUid.equals(currentUid()) || deletingCloud) {
            throw new IllegalStateException("Sync unavailable");
        }
        prefs.edit().putString("enabled_uid", expectedUid).apply();
        notifyHistoryChanged();
    }

    private void cancelPending() {
        SharedPreferences.Editor e = prefs.edit().remove("enabled_uid");
        for (String key : prefs.getAll().keySet()) {
            if (!key.startsWith("queue:")) continue;
            String id = key.substring(6);
            e.remove(key).remove("attempt:" + id).remove("ticket:" + id);
            scanDao.updateSyncStatus(id, SyncStatus.LOCAL);
        }
        e.apply();
        notifyHistoryChanged();
    }
    public void signOut() {
        setSyncEnabled(false);
        FirebaseAuth.getInstance().signOut();
    }
    private boolean allowed(String uid, String id, String ticket) {
        return uid.equals(currentUid()) && uid.equals(prefs.getString("enabled_uid", null))
                && uid.equals(prefs.getString("queue:" + id, null))
                && ticket.equals(prefs.getString("ticket:" + id, null));
    }
    public void retryPending() {
        String uid = currentUid();
        if (uid == null || !isSyncEnabled() || !connected() || deletingCloud) return;
        for (Map.Entry<String,?> entry : prefs.getAll().entrySet()) {
            if (entry.getKey().startsWith("queue:") && uid.equals(entry.getValue())) {
                String id = entry.getKey().substring(6);
                attempt(uid, id);
            }
        }
    }
    private void attempt(String uid, String id) {
        String ticket = prefs.getString("ticket:" + id, "");
        int count = prefs.getInt("attempt:" + id, 0);
        if (!allowed(uid,id,ticket) || !connected() || count >= MAX_ATTEMPTS || !inFlight.add(id)) return;
        ScanReport report;
        try { report = scanDao.findById(id); }
        catch (RuntimeException ex) { inFlight.remove(id); return; }
        if (report == null) { inFlight.remove(id); forget(id); return; }
        prefs.edit().putInt("attempt:" + id, count + 1).apply();
        try {
            remote().sync(report,uid,() -> allowed(uid,id,ticket)).addOnCompleteListener(executor,task -> {
                inFlight.remove(id);
                if (!allowed(uid,id,ticket)) return;
                if (task.isSuccessful()) {
                    forget(id);
                    prefs.edit().putString("owner:" + id, uid).apply();
                    scanDao.updateSyncStatus(id, SyncStatus.SYNCED);
                } else {
                    scanDao.updateSyncStatus(id, count + 1 >= MAX_ATTEMPTS ? SyncStatus.ERROR : SyncStatus.PENDING);
                    if (count + 1 < MAX_ATTEMPTS && connected()) main.postDelayed(() -> execute(this::retryPending), 5000L * (count+1));
                }
                notifyHistoryChanged();
            });
        } catch (RuntimeException ex) {
            inFlight.remove(id);
            if (allowed(uid,id,ticket)) scanDao.updateSyncStatus(id, count + 1 >= MAX_ATTEMPTS ? SyncStatus.ERROR : SyncStatus.PENDING);
            if (count + 1 < MAX_ATTEMPTS && connected()) main.postDelayed(() -> execute(this::retryPending), 5000L * (count+1));
            notifyHistoryChanged();
        }
    }
    private void forget(String id) {
        prefs.edit().remove("queue:"+id).remove("ticket:"+id).remove("attempt:"+id).apply();
    }
    public boolean pendingForCurrentUser(ScanReport report) {
        String uid = currentUid();
        return report.getSyncStatus() == SyncStatus.PENDING && uid != null && isSyncEnabled() && uid.equals(prefs.getString("queue:"+report.getReportId(),null));
    }
    public boolean failedForCurrentUser(ScanReport report) {
        String uid = currentUid();
        return report.getSyncStatus() == SyncStatus.ERROR && uid != null && uid.equals(prefs.getString("queue:"+report.getReportId(),null));
    }
    public boolean syncedForCurrentUser(ScanReport report) {
        String uid = currentUid();
        return report.getSyncStatus() == SyncStatus.SYNCED && uid != null && uid.equals(prefs.getString("owner:"+report.getReportId(),null));
    }
    public void fetchCloud(Consumer<List<DocumentSnapshot>> success, Runnable failure) {
        String uid = currentUid();
        if (uid == null || !connected()) { main.post(failure); return; }
        try {
            remote().fetchReports(uid).addOnCompleteListener(executor, task -> {
                if (!task.isSuccessful() || !uid.equals(currentUid())) main.post(failure);
                else main.post(() -> { if (uid.equals(currentUid())) success.accept(task.getResult().getDocuments()); else failure.run(); });
            });
        } catch (RuntimeException e) { main.post(failure); }
    }
    public void deleteCloud(Runnable success, Runnable failure) {
        String uid = currentUid();
        if (uid == null || !connected() || deletingCloud || !inFlight.isEmpty()) { main.post(failure); return; }
        setSyncEnabled(false);
        deletingCloud = true;
        deleteCloudPage(uid, 0, success, failure);
    }
    private void deleteCloudPage(String uid, int page, Runnable success, Runnable failure) {
        if (page >= 20 || !uid.equals(currentUid()) || !connected()) { deletingCloud = false; main.post(failure); return; }
        try {
            remote().fetchDeletePage(uid).addOnCompleteListener(executor, task -> {
                if (!task.isSuccessful() || !uid.equals(currentUid())) { deletingCloud = false; main.post(failure); return; }
                List<DocumentSnapshot> docs = task.getResult().getDocuments();
                if (docs.isEmpty()) {
                    for (Map.Entry<String,?> entry : prefs.getAll().entrySet()) {
                        if (entry.getKey().startsWith("owner:") && uid.equals(entry.getValue())) {
                            scanDao.updateSyncStatus(entry.getKey().substring(6),SyncStatus.LOCAL);
                            prefs.edit().remove(entry.getKey()).apply();
                        }
                    }
                    deletingCloud = false; notifyHistoryChanged(); main.post(success); return;
                }
                remote().deletePage(uid,docs).addOnCompleteListener(executor, deleted -> {
                    if (!deleted.isSuccessful()) { deletingCloud = false; main.post(failure); return; }
                    for (DocumentSnapshot doc : docs) {
                        String id = doc.getId();
                        if (uid.equals(prefs.getString("owner:"+id,null))) {
                            prefs.edit().remove("owner:"+id).apply();
                            scanDao.updateSyncStatus(id,SyncStatus.LOCAL);
                        }
                    }
                    notifyHistoryChanged();
                    deleteCloudPage(uid,page+1,success,failure);
                });
            });
        } catch (RuntimeException e) { deletingCloud = false; main.post(failure); }
    }

    public static synchronized ScanRepository getInstance(Context context) {
        if (instance == null) instance = new ScanRepository(context.getApplicationContext());
        return instance;
    }

    // Keep writes and history reads ordered, even when the user changes tabs.
    public void execute(Runnable operation) { executor.execute(operation); }

    public void addHistoryListener(Runnable listener) { historyListeners.add(listener); }
    public void removeHistoryListener(Runnable listener) { historyListeners.remove(listener); }

    private void notifyHistoryChanged() {
        main.post(() -> {
            for (Runnable listener : historyListeners) listener.run();
        });
    }

    @Override public void saveLocal(ScanReport report) {
        scanDao.upsert(report);
        notifyHistoryChanged();
    }
    @Override public List<ScanReport> getHistory() { return scanDao.getAll(); }
    @Override public ScanReport findById(String reportId) { return scanDao.findById(reportId); }
    @Override public void delete(String reportId) { forget(reportId); prefs.edit().remove("owner:"+reportId).apply(); scanDao.delete(reportId); notifyHistoryChanged(); }
    @Override public void deleteAll() {
        for (ScanReport report : scanDao.getAll()) { forget(report.getReportId()); prefs.edit().remove("owner:"+report.getReportId()).apply(); }
        scanDao.deleteAll(); notifyHistoryChanged();
    }
    @Override public void syncSelected(String reportId) {
        syncSelectedForUser(reportId, currentUid());
    }
    // Called on the repository executor; do not retarget consent to a different account.
    public void syncSelectedForUser(String reportId, String uid) {
        if (uid == null || !uid.equals(currentUid()) || !uid.equals(prefs.getString("enabled_uid", null))
                || deletingCloud || scanDao.findById(reportId) == null) throw new IllegalStateException("Sync unavailable");
        if (inFlight.contains(reportId)) return;
        prefs.edit().putString("queue:"+reportId,uid).putString("ticket:"+reportId,java.util.UUID.randomUUID().toString())
                .putInt("attempt:"+reportId,0).apply();
        scanDao.updateSyncStatus(reportId,SyncStatus.PENDING);
        notifyHistoryChanged();
        attempt(uid,reportId);
    }

    // Local offline snapshot for the scanner, not a full security report from F4.
    public void saveOfflineResult(ScanRequest request, OfflineAnalysisResult offline) {
        if (!request.getRequestId().equals(offline.getRequestId())
                || offline.getOfflineStatus() == OfflineStatus.INVALID_URL) return;
        String id = request.getRequestId();
        ScanReport snapshot = new ScanReport(id, request.getSubmittedAt(), UrlRedactor.redact(request.getRawInput()),
                offline.getHostname(), offline.getRegisteredDomain(), offline.getOfflineStatus(), OnlineStatus.NOT_REQUESTED,
                offline.getFindings(), null, SyncStatus.LOCAL, request.getInputSource(), request.getSubmittedAt(),
                OnlineAnalysisResult.notRequested(id));
        saveLocal(snapshot);
    }
}
