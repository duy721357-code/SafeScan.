package com.team.safescan.ui.scanner;

import android.app.Activity;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.view.View;
import android.widget.EditText;
import android.widget.Toast;
import android.widget.TextView;
import androidx.activity.result.ActivityResultLauncher;
import androidx.activity.result.PickVisualMediaRequest;
import androidx.activity.result.contract.ActivityResultContracts;
import androidx.appcompat.app.AlertDialog;
import androidx.fragment.app.Fragment;
import com.google.mlkit.vision.barcode.common.Barcode;
import com.google.mlkit.vision.common.InputImage;
import com.team.safescan.R;
import com.team.safescan.data.repository.ScanRepository;
import com.team.safescan.domain.analysis.ScanCoordinator;
import com.team.safescan.domain.analysis.ScanFlowCallback;
import com.team.safescan.domain.analysis.UrlParser;
import com.team.safescan.domain.model.OnlineStatus;
import com.team.safescan.ui.AnalysisText;
import com.team.safescan.domain.model.InputSource;
import com.team.safescan.domain.model.OfflineAnalysisResult;
import com.team.safescan.domain.model.OfflineStatus;
import com.team.safescan.domain.model.ScanRequest;
import com.team.safescan.ui.main.MainActivity;
import com.team.safescan.ui.report.ResultActivity;
import java.io.IOException;

public class ScanFragment extends Fragment {
    private ScanCoordinator coordinator;
    private String activeRequestId;
    private AlertDialog resultDialog;
    private AlertDialog consentDialog;
    private QrScanner qrScanner;
    private int imageGeneration;
    private final ActivityResultLauncher<Intent> camera = registerForActivityResult(
            new ActivityResultContracts.StartActivityForResult(), result -> {
                if (result.getResultCode() != Activity.RESULT_OK || result.getData() == null) return;
                String value = result.getData().getStringExtra(CameraScanActivity.EXTRA_QR_CONTENT);
                acceptQr(value, InputSource.CAMERA);
            });
    private final ActivityResultLauncher<PickVisualMediaRequest> photoPicker = registerForActivityResult(
            new ActivityResultContracts.PickVisualMedia(), this::onImageSelected);

    public ScanFragment() { super(R.layout.fragment_scan); }

    @Override
    public void onViewCreated(View view, Bundle savedInstanceState) {
        super.onViewCreated(view, savedInstanceState);
        coordinator = ((MainActivity) requireActivity()).getScanCoordinator();
        EditText urlInput = view.findViewById(R.id.url_input);
        urlInput.setSaveEnabled(false);
        urlInput.setFreezesText(false);
        view.findViewById(R.id.btn_paste_url).setOnClickListener(v -> pasteClipboard(urlInput));
        view.findViewById(R.id.btn_analyze).setOnClickListener(v -> {
            String raw = urlInput.getText().toString();
            if (UrlParser.trimInput(raw).isEmpty()) {
                urlInput.setError(getString(R.string.ss_input_empty));
                return;
            }
            urlInput.setError(null);
            startScan(raw, InputSource.TEXT);
        });
        view.findViewById(R.id.btn_scan_qr).setOnClickListener(v -> camera.launch(new Intent(requireContext(), CameraScanActivity.class)));
        view.findViewById(R.id.btn_pick_image).setOnClickListener(v -> photoPicker.launch(
                new PickVisualMediaRequest.Builder().setMediaType(ActivityResultContracts.PickVisualMedia.ImageOnly.INSTANCE).build()));
    }

    public void startScan(String rawInput, InputSource source) {
        View screen = getView();
        if (screen == null || coordinator == null || activeRequestId != null) return;
        EditText input = screen.findViewById(R.id.url_input);
        String normalized;
        try {
            normalized = new UrlParser().normalizeInput(rawInput);
        } catch (IllegalArgumentException e) {
            input.setError(getString(source == InputSource.CAMERA || source == InputSource.IMAGE
                    ? R.string.ss_qr_not_web : R.string.ss_offline_invalid));
            return;
        }
        input.setError(null);
        input.setText(normalized);
        ScanRequest request = new ScanRequest(normalized, source);
        activeRequestId = request.getRequestId();
        setBusy(screen, true);
        coordinator.startScan(request, new ScanFlowCallback() {
            @Override
            public void onOfflineReady(ScanRequest completed, OfflineAnalysisResult result) {
                if (!isCurrent(screen, completed.getRequestId())) return;
                if (result.getOfflineStatus() == OfflineStatus.INVALID_URL) {
                    coordinator.cancel(completed.getRequestId());
                    activeRequestId = null;
                    setBusy(screen, false);
                    showOfflineResult(result);
                    return;
                }
                if (coordinator.hasReportBuilder()) {
                    if (coordinator.hasThreatChecker()) {
                        ScanFlowCallback callback = this;
                        consentDialog = new AlertDialog.Builder(requireContext())
                                .setTitle(R.string.ss_online_consent_title)
                                .setMessage(R.string.ss_online_consent_body)
                                .setNegativeButton(R.string.ss_online_skip, (d, w) -> {
                                    if (isCurrent(screen, completed.getRequestId()))
                                        coordinator.continueAfterConsent(completed.withOnlineConsent(false), result, callback);
                                })
                                .setPositiveButton(R.string.ss_online_check, (d, w) -> {
                                    if (isCurrent(screen, completed.getRequestId()))
                                        coordinator.continueAfterConsent(completed.withOnlineConsent(true), result, callback);
                                })
                                .setOnCancelListener(d -> {
                                    if (isCurrent(screen, completed.getRequestId()))
                                        coordinator.continueAfterConsent(completed.withOnlineConsent(false), result, callback);
                                }).show();
                    } else {
                        coordinator.continueAfterConsent(completed, result, this);
                    }
                    return;
                }
                coordinator.cancel(completed.getRequestId());
                activeRequestId = null;
                setBusy(screen, false);
                saveOffline(completed, result);
                showOfflineResult(result);
            }

            @Override
            public void onReportReady(String reportId) {
                if (!isCurrent(screen, request.getRequestId())) {
                    if (coordinator != null) coordinator.releasePendingReport(reportId);
                    return;
                }
                activeRequestId = null;
                setBusy(screen, false);
                startActivity(ResultActivity.createIntent(requireContext(), reportId));
            }

            @Override
            public void onError(String requestId, String messageVi) {
                if (!isCurrent(screen, requestId)) return;
                activeRequestId = null;
                setBusy(screen, false);
                notifyUser(R.string.ss_analysis_pending);
            }
        });
    }

    private boolean isCurrent(View screen, String requestId) {
        return isAdded() && getView() == screen && requestId.equals(activeRequestId);
    }

    private void setBusy(View screen, boolean busy) {
        TextView analyze = screen.findViewById(R.id.btn_analyze);
        analyze.setEnabled(!busy);
        analyze.setText(busy ? R.string.ss_processing : R.string.ss_analyze);
        screen.findViewById(R.id.btn_scan_qr).setEnabled(!busy);
        screen.findViewById(R.id.btn_pick_image).setEnabled(!busy);
        screen.findViewById(R.id.url_input).setEnabled(!busy);
        screen.findViewById(R.id.btn_paste_url).setEnabled(!busy);
    }

    private void cancelActiveScan() {
        if (coordinator != null && activeRequestId != null) coordinator.cancel(activeRequestId);
        activeRequestId = null;
        if (consentDialog != null) consentDialog.dismiss();
        consentDialog = null;
    }

    public void acceptSharedUrl(String value) {
        View screen = getView();
        if (screen == null || value == null) return;
        cancelActiveScan();
        imageGeneration++;
        setBusy(screen, false);
        if (resultDialog != null) {
            resultDialog.dismiss();
            resultDialog = null;
        }
        EditText input = screen.findViewById(R.id.url_input);
        input.setText(value);
        input.setError(null);
        startScan(value, InputSource.SHARE);
    }

    private void acceptQr(String value, InputSource source) {
        View screen = getView();
        if (screen == null || !isAdded() || activeRequestId != null) return;
        if (value == null || value.trim().isEmpty()) { notifyUser(R.string.ss_qr_missing); return; }
        ((EditText) screen.findViewById(R.id.url_input)).setText(value);
        startScan(value, source);
    }

    private void onImageSelected(Uri uri) {
        View screen = getView();
        if (uri == null || screen == null || !isAdded() || activeRequestId != null) return;
        int generation = ++imageGeneration;
        setBusy(screen, true);
        try {
            InputImage image = InputImage.fromFilePath(requireContext(), uri);
            if (qrScanner == null) qrScanner = new QrScanner();
            qrScanner.scan(image).addOnCompleteListener(task -> {
                if (getView() != screen || !isAdded() || generation != imageGeneration) return;
                setBusy(screen, false);
                if (!task.isSuccessful()) { notifyUser(R.string.ss_image_error); return; }
                String value = null;
                for (Barcode code : task.getResult()) {
                    String raw = code.getRawValue();
                    if (raw == null || raw.trim().isEmpty()) continue;
                    if (value != null && !value.equals(raw)) {
                        notifyUser(R.string.ss_qr_multiple); return;
                    }
                    value = raw;
                }
                acceptQr(value, InputSource.IMAGE);
            });
        } catch (IOException | RuntimeException e) {
            setBusy(screen, false);
            notifyUser(R.string.ss_image_error);
        }
    }

    // Displays actual offline evidence independently of the final report screen.
    private void showOfflineResult(OfflineAnalysisResult result) {
        if (result.getOfflineStatus() == OfflineStatus.INVALID_URL) {
            View view = getView();
            if (view != null) ((EditText) view.findViewById(R.id.url_input)).setError(getString(R.string.ss_offline_invalid));
            return;
        }
        OfflineStatus offline = result.getOfflineStatus();
        OnlineStatus online = OnlineStatus.NOT_REQUESTED;
        String text = AnalysisText.status(offline, online) + "\n\n"
                + AnalysisText.onlineStatus(online) + "\n" + AnalysisText.advice(offline, online)
                + "\n\n" + AnalysisText.details(result.getHostname(), result.getAsciiHostname(),
                result.getRegisteredDomain(), result.getFindings());
        if (resultDialog != null) resultDialog.dismiss();
        resultDialog = new AlertDialog.Builder(requireContext())
                .setTitle(R.string.ss_offline_title)
                .setMessage(text)
                .setPositiveButton(R.string.ss_close, null)
                .show();
    }

    private void pasteClipboard(EditText input) {
        try {
            ClipboardManager clipboard = (ClipboardManager) requireContext().getSystemService(Context.CLIPBOARD_SERVICE);
            ClipData clip = clipboard == null ? null : clipboard.getPrimaryClip();
            CharSequence text = clip == null || clip.getItemCount() == 0 ? null : clip.getItemAt(0).getText();
            if (text == null || text.toString().trim().isEmpty()) {
                notifyUser(R.string.ss_clipboard_empty);
                return;
            }
            input.setText(UrlParser.trimInput(text.toString()));
            input.setSelection(input.length());
            input.setError(null);
        } catch (RuntimeException e) { notifyUser(R.string.ss_clipboard_error); }
    }

    private void saveOffline(ScanRequest request, OfflineAnalysisResult result) {
        Context app = requireContext().getApplicationContext();
        ScanRepository repository = ScanRepository.getInstance(app);
        repository.execute(() -> {
            try { repository.saveOfflineResult(request, result); }
            catch (RuntimeException e) {
                new Handler(Looper.getMainLooper()).post(() ->
                        Toast.makeText(app, R.string.ss_history_save_error, Toast.LENGTH_SHORT).show());
            }
        });
    }

    private void notifyUser(int message) {
        if (isAdded()) Toast.makeText(requireContext(), message, Toast.LENGTH_SHORT).show();
    }

    @Override
    public void onDestroyView() {
        cancelActiveScan();
        if (consentDialog != null) consentDialog.dismiss();
        consentDialog = null;
        coordinator = null;
        imageGeneration++;
        if (resultDialog != null) resultDialog.dismiss();
        resultDialog = null;
        if (qrScanner != null) qrScanner.close();
        qrScanner = null;
        super.onDestroyView();
    }
}
