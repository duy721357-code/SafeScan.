package com.team.safescan.data.remote;

import com.google.android.gms.tasks.Task;
import com.google.firebase.auth.FirebaseAuth;
import com.google.firebase.firestore.*;
import com.team.safescan.domain.model.*;
import com.team.safescan.util.UrlRedactor;
import java.time.Instant;
import java.util.*;
import java.util.function.BooleanSupplier;

public final class FirebaseSyncRepository {
    private final FirebaseFirestore db;
    public FirebaseSyncRepository() {
        db = FirebaseFirestore.getInstance();
        db.setFirestoreSettings(new FirebaseFirestoreSettings.Builder()
                .setLocalCacheSettings(MemoryCacheSettings.newBuilder().build()).build());
    }
    private CollectionReference reports(String uid) {
        return db.collection("users").document(uid).collection("reports");
    }
    private static boolean sameUser(String uid) {
        com.google.firebase.auth.FirebaseUser user = FirebaseAuth.getInstance().getCurrentUser();
        return user != null && uid.equals(user.getUid());
    }
    // Transactions are not queued as offline writes by Firestore.
    public Task<Void> sync(ScanReport report, String uid, BooleanSupplier allowed) {
        Map<String,Object> payload = toSafeDocument(report);
        DocumentReference ref = reports(uid).document(report.getReportId());
        return db.runTransaction(tx -> {
            if (!sameUser(uid) || !allowed.getAsBoolean()) throw cancelled();
            DocumentSnapshot existing = tx.get(ref);
            if (!sameUser(uid) || !allowed.getAsBoolean()) throw cancelled();
            // Reports are immutable snapshots once uploaded; never overwrite a newer cloud copy.
            if (!existing.exists()) tx.set(ref, payload);
            return null;
        });
    }
    public Task<QuerySnapshot> fetchReports(String uid) {
        return reports(uid).orderBy("createdAt", Query.Direction.DESCENDING).get(Source.SERVER);
    }
    public Task<QuerySnapshot> fetchDeletePage(String uid) {
        return reports(uid).limit(100).get(Source.SERVER);
    }
    public Task<Void> deletePage(String uid, List<DocumentSnapshot> docs) {
        return db.runTransaction(tx -> {
            if (!sameUser(uid)) throw cancelled();
            for (DocumentSnapshot doc : docs) tx.get(doc.getReference());
            if (!sameUser(uid)) throw cancelled();
            for (DocumentSnapshot doc : docs) tx.delete(doc.getReference());
            return null;
        });
    }
    private static FirebaseFirestoreException cancelled() {
        return new FirebaseFirestoreException("Cancelled", FirebaseFirestoreException.Code.ABORTED);
    }
    public static Map<String,Object> toSafeDocument(ScanReport r) {
        Map<String,Object> data = new HashMap<>();
        data.put("createdAt", Instant.parse(r.getCreatedAt()).toEpochMilli());
        data.put("updatedAt", Instant.parse(r.getUpdatedAt()).toEpochMilli());
        data.put("hostname", UrlRedactor.safeHost(r.getHostname()));
        data.put("registeredDomain", UrlRedactor.safeHost(r.getRegisteredDomain()));
        data.put("offlineStatus", r.getOfflineStatus().name());
        data.put("onlineStatus", r.getOnlineStatus().name());
        List<Map<String,Object>> findings = new ArrayList<>();
        for (Finding f : r.getFindings()) {
            if (findings.size() >= 100) break;
            String code = f.getRuleCode();
            if (!Arrays.asList("USERINFO_HOST","UNICODE_CONFUSABLE","LOOKALIKE_DIGIT","LOOKALIKE_TYPO","MISLEADING_SUBDOMAIN").contains(code)) continue;
            Map<String,Object> safe = new HashMap<>();
            safe.put("ruleCode", code);
            safe.put("comparedTo", UrlRedactor.safeHost(f.getComparedTo()));
            String ch = f.getCharacter();
            safe.put("character", ch != null && ch.codePointCount(0,ch.length()) == 1 && !Character.isISOControl(ch.codePointAt(0)) ? ch : null);
            String cp = f.getCodePoint();
            safe.put("codePoint", cp != null && cp.matches("U\\+[0-9A-Fa-f]{4,6}") ? cp : null);
            findings.add(safe);
        }
        data.put("safeFindings", findings);
        return data;
    }
}
