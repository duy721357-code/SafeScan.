package com.team.safescan.ui.account;

import android.content.Intent;
import android.os.Bundle;
import android.view.View;
import android.widget.Button;
import android.widget.TextView;
import android.widget.Toast;
import androidx.appcompat.app.AlertDialog;
import androidx.appcompat.widget.SwitchCompat;
import androidx.fragment.app.Fragment;
import com.google.firebase.auth.FirebaseAuth;
import com.google.firebase.auth.FirebaseUser;
import com.google.firebase.firestore.DocumentSnapshot;
import com.team.safescan.R;
import com.team.safescan.data.repository.ScanRepository;
import com.team.safescan.domain.model.*;
import com.team.safescan.ui.AnalysisText;
import java.util.List;
import java.util.Map;

public class AccountFragment extends Fragment {
    private ScanRepository repository;
    private boolean busy, rendering;
    private AlertDialog dialog;
    private final FirebaseAuth.AuthStateListener authChanged = auth -> render();
    private final Runnable historyChanged = this::render;
    public AccountFragment() { super(R.layout.fragment_account); }
    @Override public void onViewCreated(View view, Bundle state) {
        super.onViewCreated(view,state);
        repository = ScanRepository.getInstance(requireContext());
        view.findViewById(R.id.btn_login).setOnClickListener(v -> {
            if (FirebaseAuth.getInstance().getCurrentUser() == null) startActivity(new Intent(requireContext(), LoginActivity.class));
            else confirm(R.string.ss_sign_out, R.string.ss_sign_out_confirm, () -> runLocal(repository::signOut));
        });
        SwitchCompat toggle = view.findViewById(R.id.sync_switch);
        toggle.setOnCheckedChangeListener((button, checked) -> {
            if (rendering || busy) return;
            if (checked) {
                render();
                confirm(R.string.ss_sync_enable, R.string.ss_sync_consent, () -> runLocal(() -> repository.setSyncEnabled(true)));
            } else runLocal(() -> repository.setSyncEnabled(false));
        });
        view.findViewById(R.id.btn_cloud_reports).setOnClickListener(v -> loadCloud());
        view.findViewById(R.id.btn_delete_cloud).setOnClickListener(v -> confirm(R.string.ss_delete_cloud, R.string.ss_cloud_delete_confirm, this::deleteCloud));
        render();
    }
    @Override public void onStart() {
        super.onStart();
        FirebaseAuth.getInstance().addAuthStateListener(authChanged);
        repository.addHistoryListener(historyChanged);
    }
    @Override public void onStop() {
        FirebaseAuth.getInstance().removeAuthStateListener(authChanged);
        repository.removeHistoryListener(historyChanged);
        super.onStop();
    }
    private void render() {
        View screen = getView();
        if (screen == null) return;
        FirebaseUser user = FirebaseAuth.getInstance().getCurrentUser();
        boolean signed = user != null;
        ((TextView) screen.findViewById(R.id.account_identity)).setText(signed ? user.getEmail() : getString(R.string.ss_guest));
        ((TextView) screen.findViewById(R.id.account_description)).setText(signed ? R.string.ss_account_signed : R.string.ss_guest_desc);
        Button login = screen.findViewById(R.id.btn_login);
        login.setText(signed ? R.string.ss_sign_out : R.string.ss_login);
        login.setBackgroundResource(signed ? R.drawable.ss_auth_secondary : R.drawable.ss_auth_primary);
        login.setTextColor(androidx.core.content.ContextCompat.getColorStateList(requireContext(),
                signed ? R.color.ss_auth_secondary_text : R.color.ss_auth_primary_text));
        login.setEnabled(!busy);
        SwitchCompat toggle = screen.findViewById(R.id.sync_switch);
        rendering = true;
        toggle.setChecked(repository.isSyncEnabled());
        toggle.setText(repository.isSyncEnabled() ? R.string.ss_sync_on : R.string.ss_sync_off);
        toggle.setEnabled(signed && !busy);
        rendering = false;
        screen.findViewById(R.id.btn_cloud_reports).setEnabled(signed && !busy);
        screen.findViewById(R.id.btn_delete_cloud).setEnabled(signed && !busy);
        screen.findViewById(R.id.account_progress).setVisibility(busy ? View.VISIBLE : View.GONE);
    }
    private void confirm(int title, int body, Runnable yes) {
        String uid = repository.currentUid();
        if (dialog != null) dialog.dismiss();
        dialog = new AlertDialog.Builder(requireContext()).setTitle(title).setMessage(body)
                .setNegativeButton(R.string.ss_cancel,null).setPositiveButton(R.string.ss_continue,(d,w) -> { if (java.util.Objects.equals(uid,repository.currentUid())) yes.run(); }).show();
    }
    private void runLocal(Runnable action) {
        View screen = getView(); busy = true; render();
        String uid = repository.currentUid();
        repository.execute(() -> {
            try { if (!java.util.Objects.equals(uid,repository.currentUid())) throw new IllegalStateException(); action.run(); screen.post(() -> complete(screen,0)); }
            catch (RuntimeException e) { screen.post(() -> complete(screen,R.string.ss_sync_error)); }
        });
    }
    private void complete(View screen,int text) {
        if (getView() != screen || !isAdded()) return;
        busy = false; render();
        if (text != 0) Toast.makeText(requireContext(),text,Toast.LENGTH_LONG).show();
    }
    private void loadCloud() {
        View screen = getView(); busy = true; render();
        repository.execute(() -> repository.fetchCloud(docs -> {
            complete(screen,0);
            if (getView() == screen && isAdded()) showCloud(docs);
        }, () -> complete(screen,R.string.ss_cloud_error)));
    }
    private void showCloud(List<DocumentSnapshot> docs) {
        if (dialog != null) dialog.dismiss();
        if (docs.isEmpty()) {
            dialog = new AlertDialog.Builder(requireContext()).setTitle(R.string.ss_cloud_reports)
                    .setMessage(R.string.ss_cloud_empty).setPositiveButton(R.string.ss_close,null).show(); return;
        }
        String[] labels = new String[docs.size()];
        for (int i=0;i<docs.size();i++) {
            DocumentSnapshot doc = docs.get(i);
            labels[i] = host(doc) + "\n" + status(doc);
        }
        dialog = new AlertDialog.Builder(requireContext()).setTitle(R.string.ss_cloud_reports)
                .setItems(labels,(d,i) -> showCloudDetail(docs.get(i))).setNegativeButton(R.string.ss_close,null).show();
    }
    private String host(DocumentSnapshot doc) {
        Object h = doc.get("hostname");
        return h instanceof String ? (String)h : getString(R.string.ss_cloud_unknown_host);
    }
    private String status(DocumentSnapshot doc) {
        try { return AnalysisText.status(OfflineStatus.valueOf(doc.getString("offlineStatus")),OnlineStatus.valueOf(doc.getString("onlineStatus"))); }
        catch (RuntimeException e) { return getString(R.string.ss_cloud_unknown); }
    }
    private void showCloudDetail(DocumentSnapshot doc) {
        StringBuilder text = new StringBuilder(host(doc)).append("\n\n").append(status(doc));
        try {
            OfflineStatus offline = OfflineStatus.valueOf(doc.getString("offlineStatus"));
            OnlineStatus online = OnlineStatus.valueOf(doc.getString("onlineStatus"));
            text.append("\n").append(AnalysisText.onlineStatus(online)).append("\n\n").append(AnalysisText.advice(offline,online));
            Object raw = doc.get("safeFindings");
            if (raw instanceof List) for (Object item : (List<?>)raw) {
                if (!(item instanceof Map)) continue;
                Map<?,?> f = (Map<?,?>)item;
                Finding finding = new Finding(str(f,"ruleCode"),null,null,str(f,"character"),str(f,"codePoint"),-1,str(f,"comparedTo"),null);
                text.append("\n\n• ").append(AnalysisText.finding(finding));
            }
        } catch (RuntimeException e) { text.append("\n").append(getString(R.string.ss_cloud_unknown)); }
        dialog = new AlertDialog.Builder(requireContext()).setTitle(R.string.ss_history_detail).setMessage(text)
                .setPositiveButton(R.string.ss_close,null).setNeutralButton(R.string.ss_cloud_reports,(d,w) -> loadCloud()).show();
    }
    private static String str(Map<?,?> map,String key) { Object value=map.get(key); return value instanceof String ? (String)value : null; }
    private void deleteCloud() {
        View screen = getView(); busy = true; render();
        String uid = repository.currentUid();
        repository.execute(() -> {
            if (uid == null || !uid.equals(repository.currentUid())) { screen.post(() -> complete(screen,R.string.ss_cloud_delete_error)); return; }
            repository.deleteCloud(() -> complete(screen,R.string.ss_cloud_deleted), () -> complete(screen,R.string.ss_cloud_delete_error));
        });
    }
    @Override public void onDestroyView() {
        if (dialog != null) dialog.dismiss(); dialog = null; busy=false;
        super.onDestroyView();
    }
}
