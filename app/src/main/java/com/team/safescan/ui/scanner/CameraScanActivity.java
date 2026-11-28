package com.team.safescan.ui.scanner;

import android.Manifest;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.os.Bundle;
import android.widget.Toast;
import androidx.activity.result.ActivityResultLauncher;
import androidx.activity.result.contract.ActivityResultContracts;
import androidx.annotation.OptIn;
import androidx.appcompat.app.AppCompatActivity;
import androidx.camera.core.CameraSelector;
import androidx.camera.core.ExperimentalGetImage;
import androidx.camera.core.ImageAnalysis;
import androidx.camera.core.ImageProxy;
import androidx.camera.core.Preview;
import androidx.camera.lifecycle.ProcessCameraProvider;
import androidx.camera.view.PreviewView;
import androidx.core.content.ContextCompat;
import com.google.common.util.concurrent.ListenableFuture;
import com.google.mlkit.vision.barcode.common.Barcode;
import com.google.mlkit.vision.common.InputImage;
import com.team.safescan.R;

public final class CameraScanActivity extends AppCompatActivity {
    public static final String EXTRA_QR_CONTENT = "com.team.safescan.QR_CONTENT";
    private QrScanner qrScanner;
    private ImageAnalysis analysis;
    private boolean finished;
    private final ActivityResultLauncher<String> permission = registerForActivityResult(
            new ActivityResultContracts.RequestPermission(), granted -> {
                if (granted) startCamera(); else fail(R.string.ss_camera_denied);
            });

    @Override protected void onCreate(Bundle savedInstanceState) {
        getTheme().applyStyle(R.style.ThemeOverlay_SafeScan_Controls, true);
        super.onCreate(savedInstanceState);
        if (getSupportActionBar() != null) getSupportActionBar().hide();
        setContentView(R.layout.activity_camera_scan);
        findViewById(R.id.ss_camera_close).setOnClickListener(v -> finish());
        qrScanner = new QrScanner();
        if (ContextCompat.checkSelfPermission(this, Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED) {
            startCamera();
        } else permission.launch(Manifest.permission.CAMERA);
    }

    private void startCamera() {
        ListenableFuture<ProcessCameraProvider> future = ProcessCameraProvider.getInstance(this);
        future.addListener(() -> {
            if (isFinishing() || isDestroyed()) return;
            try {
                ProcessCameraProvider provider = future.get();
                PreviewView view = findViewById(R.id.ss_camera_preview);
                Preview preview = new Preview.Builder().build();
                preview.setSurfaceProvider(view.getSurfaceProvider());
                analysis = new ImageAnalysis.Builder()
                        .setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST).build();
                analysis.setAnalyzer(ContextCompat.getMainExecutor(this), this::onFrame);
                provider.bindToLifecycle(this, CameraSelector.DEFAULT_BACK_CAMERA, preview, analysis);
            } catch (Exception e) { fail(R.string.ss_camera_error); }
        }, ContextCompat.getMainExecutor(this));
    }

    @OptIn(markerClass = ExperimentalGetImage.class)
    private void onFrame(ImageProxy frame) {
        if (finished || isFinishing() || isDestroyed() || frame.getImage() == null) {
            frame.close(); return;
        }
        try {
            InputImage image = InputImage.fromMediaImage(frame.getImage(), frame.getImageInfo().getRotationDegrees());
            qrScanner.scan(image).addOnCompleteListener(ContextCompat.getMainExecutor(this), task -> {
                try {
                    if (finished || isFinishing() || isDestroyed()) return;
                    if (!task.isSuccessful()) { fail(R.string.ss_camera_error); return; }
                    String value = null;
                    for (Barcode code : task.getResult()) {
                        String raw = code.getRawValue();
                        if (raw == null || raw.trim().isEmpty()) continue;
                        if (value != null && !value.equals(raw)) return;
                        value = raw;
                    }
                    if (value != null) returnQrContent(value);
                } finally { frame.close(); }
            });
        } catch (RuntimeException e) {
            frame.close(); fail(R.string.ss_camera_error);
        }
    }

    private void returnQrContent(String value) {
        finished = true;
        if (analysis != null) analysis.clearAnalyzer();
        setResult(RESULT_OK, new Intent().putExtra(EXTRA_QR_CONTENT, value));
        finish();
    }

    private void fail(int message) {
        if (isFinishing() || isDestroyed()) return;
        finished = true;
        Toast.makeText(this, message, Toast.LENGTH_SHORT).show();
        finish();
    }

    @Override protected void onDestroy() {
        finished = true;
        if (analysis != null) analysis.clearAnalyzer();
        if (qrScanner != null) qrScanner.close();
        super.onDestroy();
    }
}
