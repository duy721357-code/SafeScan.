package com.team.safescan.ui.main;

import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.content.res.AssetManager;
import android.content.Intent;
import android.widget.Toast;
import android.view.View;
import androidx.appcompat.app.AppCompatActivity;
import androidx.appcompat.widget.Toolbar;
import androidx.core.graphics.Insets;
import androidx.core.view.ViewCompat;
import androidx.core.view.WindowInsetsCompat;
import androidx.fragment.app.Fragment;
import com.google.android.material.bottomnavigation.BottomNavigationView;
import com.team.safescan.R;
import com.team.safescan.data.remote.OnlineThreatRepository;
import com.team.safescan.data.repository.ScanRepository;
import com.team.safescan.domain.analysis.OfflineAnalyzer;
import com.team.safescan.domain.analysis.ReportBuilder;
import com.team.safescan.domain.analysis.ScanCoordinator;
import com.team.safescan.domain.analysis.OfflineAnalysisService;
import com.team.safescan.ui.report.ReportFeatureBinder;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.Reader;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.Executors;
import com.team.safescan.ui.scanner.ScanFragment;
import com.team.safescan.ui.scanner.ShareIntentHandler;
import com.team.safescan.ui.history.HistoryFragment;
import com.team.safescan.ui.education.EducationFragment;
import com.team.safescan.ui.account.AccountFragment;

public class MainActivity extends AppCompatActivity {
    private final ShareIntentHandler shareIntentHandler = new ShareIntentHandler();
    private BottomNavigationView bottomNavigation;
    private ScanCoordinator scanCoordinator;
    private OnlineThreatRepository onlineThreatRepository;
    private OfflineAnalysisService offlineEngine;
    private boolean resumed;
    private String pendingSharedUrl;
    private int activeTab = R.id.nav_scan;
    private static final String KEY_TAB = "safescan.selectedTab";

    // Thay bằng URL HTTPS của backend proxy (hoặc http://10.0.2.2:PORT/... khi chạy local)
    private static final String THREAT_PROXY_URL = "https://safescan-backend-jn02.onrender.com/api/v1/threat-check";

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        getTheme().applyStyle(R.style.ThemeOverlay_SafeScan_Controls, true);
        super.onCreate(savedInstanceState);
        ScanRepository repository = ScanRepository.getInstance(this);
        Handler mainHandler = new Handler(Looper.getMainLooper());
        AssetManager assets = getApplicationContext().getAssets();
        OfflineAnalyzer offlineAnalyzer = request -> loadEngine(assets).analyze(request);
        ReportBuilder reportBuilder = new ReportBuilder();
        onlineThreatRepository = new OnlineThreatRepository(this, THREAT_PROXY_URL);
        scanCoordinator = new ScanCoordinator(offlineAnalyzer,
                onlineThreatRepository, reportBuilder::buildReport, Executors.newScheduledThreadPool(2), mainHandler::post);
        ReportFeatureBinder.bind(scanCoordinator, repository, offlineAnalyzer);
        if (getSupportActionBar() != null) getSupportActionBar().hide();
        setContentView(R.layout.activity_main);
        View root = findViewById(R.id.safescan_root);
        // Keep the UI clear of system bars (also on edge-to-edge Android versions).
        ViewCompat.setOnApplyWindowInsetsListener(root, (view, windowInsets) -> {
            Insets bars = windowInsets.getInsets(WindowInsetsCompat.Type.systemBars()
                    | WindowInsetsCompat.Type.displayCutout());
            Insets ime = windowInsets.getInsets(WindowInsetsCompat.Type.ime());
            view.setPadding(bars.left, bars.top, bars.right, Math.max(bars.bottom, ime.bottom));
            return WindowInsetsCompat.CONSUMED;
        });
        ViewCompat.requestApplyInsets(root);

        Toolbar toolbar = findViewById(R.id.safescan_toolbar);
        toolbar.inflateMenu(R.menu.options_menu);
        toolbar.setOnMenuItemClickListener(item -> {
            if (item.getItemId() == R.id.menu_privacy) {
                bottomNavigation.setSelectedItemId(R.id.nav_account);
                return true;
            }
            return false;
        });

        bottomNavigation = findViewById(R.id.bottom_navigation);
        bottomNavigation.setOnItemSelectedListener(item -> selectTab(item.getItemId()));
        if (savedInstanceState != null) {
            activeTab = savedInstanceState.getInt(KEY_TAB, R.id.nav_scan);
        }
        bottomNavigation.setSelectedItemId(activeTab);
        selectTab(activeTab);
        handleShare(getIntent());
    }

    @Override protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        handleShare(intent);
    }

    private void handleShare(Intent intent) {
        if (intent == null || !Intent.ACTION_SEND.equals(intent.getAction())) return;
        String url = shareIntentHandler.extractUrl(intent);
        setIntent(new Intent(this, MainActivity.class));
        if (url == null) {
            Toast.makeText(this, R.string.ss_share_invalid, Toast.LENGTH_SHORT).show();
            return;
        }
        pendingSharedUrl = url;
        deliverSharedUrl();
    }

    @Override
    protected void onPostResume() {
        super.onPostResume();
        resumed = true;
        deliverSharedUrl();
    }

    @Override
    protected void onPause() {
        resumed = false;
        super.onPause();
    }

    private void deliverSharedUrl() {
        if (!resumed || pendingSharedUrl == null || getSupportFragmentManager().isStateSaved()) return;
        bottomNavigation.setSelectedItemId(R.id.nav_scan);
        if (!selectTab(R.id.nav_scan)) return;
        Fragment current = getSupportFragmentManager().findFragmentById(R.id.fragment_container);
        if (current instanceof ScanFragment && current.getView() != null) {
            String url = pendingSharedUrl;
            pendingSharedUrl = null;
            ((ScanFragment) current).acceptSharedUrl(url);
        }
    }

    private boolean selectTab(int itemId) {
        if (getSupportFragmentManager().isStateSaved()) return false;
        String tag;
        Fragment fragment;
        if (itemId == R.id.nav_scan) { tag = "scan"; }
        else if (itemId == R.id.nav_history) { tag = "history"; }
        else if (itemId == R.id.nav_education) { tag = "education"; }
        else if (itemId == R.id.nav_account) { tag = "account"; }
        else return false;

        Fragment current = getSupportFragmentManager().findFragmentById(R.id.fragment_container);
        if (current != null && tag.equals(current.getTag())) {
            activeTab = itemId;
            return true;
        }
        if (itemId == R.id.nav_scan) fragment = new ScanFragment();
        else if (itemId == R.id.nav_history) fragment = new HistoryFragment();
        else if (itemId == R.id.nav_education) fragment = new EducationFragment();
        else fragment = new AccountFragment();
        getSupportFragmentManager().beginTransaction()
                .setReorderingAllowed(true)
                .replace(R.id.fragment_container, fragment, tag)
                .commitNow();
        activeTab = itemId;
        return true;
    }

    @Override
    protected void onSaveInstanceState(Bundle outState) {
        outState.putInt(KEY_TAB, activeTab);
        super.onSaveInstanceState(outState);
    }

    public ScanCoordinator getScanCoordinator() {
        return scanCoordinator;
    }

    private synchronized OfflineAnalysisService loadEngine(AssetManager assets) {
        if (offlineEngine == null) {
            try (Reader psl = reader(assets, "public_suffix_list.dat");
                 Reader confusables = reader(assets, "confusables.txt");
                 Reader brands = reader(assets, "brand_domains.json")) {
                offlineEngine = new OfflineAnalysisService(psl, confusables, brands);
            } catch (IOException e) {
                throw new IllegalStateException("Không thể tải dữ liệu phân tích.", e);
            }
        }
        return offlineEngine;
    }

    private static Reader reader(AssetManager assets, String name) throws IOException {
        return new InputStreamReader(assets.open(name), StandardCharsets.UTF_8);
    }

    @Override
    protected void onDestroy() {
        if (scanCoordinator != null) scanCoordinator.close();
        if (onlineThreatRepository != null) onlineThreatRepository.close();
        super.onDestroy();
    }
}