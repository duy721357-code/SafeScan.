package com.team.safescan.data.remote;

import android.content.Context;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;

import com.team.safescan.domain.analysis.RiskAnalyzer;
import com.team.safescan.domain.analysis.ThreatCallback;
import com.team.safescan.domain.analysis.ThreatChecker;
import com.team.safescan.domain.model.OnlineAnalysisResult;
import com.team.safescan.domain.model.OnlineStatus;
import com.team.safescan.domain.model.RdapResult;
import com.team.safescan.domain.model.ScanRequest;
import com.team.safescan.util.NetworkExecutor;

import org.json.JSONObject;

import java.time.Instant;
import java.util.Collections;
import java.util.Objects;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Kho điều phối kiểm tra trực tuyến (F3 — Threat Intelligence).
 * Chạy song song Safe Browsing V5 và RDAP; bảo toàn kết quả Safe Browsing kể cả khi RDAP timeout.
 */
public final class OnlineThreatRepository implements ThreatChecker, AutoCloseable {

    private static final long SAFE_BROWSING_WAIT_SECONDS = 12L;
    private static final long RDAP_EXTRA_GRACE_SECONDS = 2L;

    private final ConnectivityManager connectivityManager;
    private final ThreatApiClient threatApiClient;
    private final RdapClient rdapClient;
    private final NetworkExecutor networkExecutor;

    public OnlineThreatRepository(Context context, String gatewayUrl) {
        this(
                context,
                new ThreatApiClient(gatewayUrl),
                new RdapClient(),
                new NetworkExecutor()
        );
    }

    public OnlineThreatRepository(Context context,
                                  ThreatApiClient threatApiClient,
                                  RdapClient rdapClient,
                                  NetworkExecutor networkExecutor) {
        Objects.requireNonNull(context, "context");
        this.connectivityManager = (ConnectivityManager) context.getApplicationContext()
                .getSystemService(Context.CONNECTIVITY_SERVICE);
        this.threatApiClient = Objects.requireNonNull(threatApiClient, "threatApiClient");
        this.rdapClient = Objects.requireNonNull(rdapClient, "rdapClient");
        this.networkExecutor = Objects.requireNonNull(networkExecutor, "networkExecutor");
    }

    @Override
    public void check(ScanRequest request, String registeredDomain, ThreatCallback callback) {
        Objects.requireNonNull(request, "request");
        Objects.requireNonNull(callback, "callback");

        if (networkExecutor.isShutdown()) {
            return;
        }

        if (!isOnline()) {
            OnlineAnalysisResult offlineResult = new OnlineAnalysisResult(
                    request.getRequestId(),
                    OnlineStatus.OFFLINE,
                    ThreatApiClient.DEFAULT_PROVIDER,
                    Collections.emptyList(),
                    Instant.now().toString(),
                    "OFFLINE",
                    null
            );
            complete(offlineResult, callback);
            return;
        }

        networkExecutor.execute(() -> {
            CountDownLatch sbLatch = new CountDownLatch(1);
            CountDownLatch rdapLatch = new CountDownLatch(1);

            AtomicReference<OnlineAnalysisResult> apiResultRef = new AtomicReference<>();
            AtomicReference<RdapResult> rdapResultRef = new AtomicReference<>();

            // Nhánh fork 1: Safe Browsing V5 qua Backend Proxy
            networkExecutor.execute(() -> {
                try {
                    JSONObject rawJson = threatApiClient.checkUrl(
                            request.getRawInput(),
                            request.getRequestId(),
                            registeredDomain
                    );
                    apiResultRef.set(threatApiClient.parseResponse(rawJson, request.getRequestId()));
                } catch (Exception e) {
                    apiResultRef.set(new OnlineAnalysisResult(
                            request.getRequestId(),
                            OnlineStatus.API_ERROR,
                            ThreatApiClient.DEFAULT_PROVIDER,
                            Collections.emptyList(),
                            Instant.now().toString(),
                            "THREAT_CHECK_FAILED",
                            null
                    ));
                } finally {
                    sbLatch.countDown();
                }
            });

            // Nhánh fork 2: Tra cứu RDAP song song
            networkExecutor.execute(() -> {
                try {
                    rdapResultRef.set(rdapClient.lookup(registeredDomain));
                } catch (Exception e) {
                    rdapResultRef.set(new RdapResult(
                            RiskAnalyzer.RDAP_ERROR,
                            null,
                            null,
                            null,
                            Collections.emptyList()
                    ));
                } finally {
                    rdapLatch.countDown();
                }
            });

            // Đợi kết quả chính từ Safe Browsing
            OnlineAnalysisResult apiResult;
            try {
                boolean sbFinished = sbLatch.await(SAFE_BROWSING_WAIT_SECONDS, TimeUnit.SECONDS);
                apiResult = sbFinished ? apiResultRef.get() : null;
                if (apiResult == null) {
                    apiResult = new OnlineAnalysisResult(
                            request.getRequestId(),
                            sbFinished ? OnlineStatus.API_ERROR : OnlineStatus.TIMEOUT,
                            ThreatApiClient.DEFAULT_PROVIDER,
                            Collections.emptyList(),
                            Instant.now().toString(),
                            sbFinished ? "EMPTY_RESULT" : "TIMEOUT",
                            null
                    );
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                complete(new OnlineAnalysisResult(
                        request.getRequestId(),
                        OnlineStatus.API_ERROR,
                        ThreatApiClient.DEFAULT_PROVIDER,
                        Collections.emptyList(),
                        Instant.now().toString(),
                        "INTERRUPTED",
                        null
                ), callback);
                return;
            }

            // Đợi thêm tối đa 2s cho RDAP nếu chưa xong; nếu RDAP timeout thì fallback RDAP_ERROR,
            // tuyệt đối không làm mất kết quả Safe Browsing (THREAT_FOUND / NO_KNOWN_THREAT).
            RdapResult mergedRdap = apiResult.getRdapResult();
            if (mergedRdap == null) {
                try {
                    boolean rdapFinished = rdapLatch.await(RDAP_EXTRA_GRACE_SECONDS, TimeUnit.SECONDS);
                    if (rdapFinished && rdapResultRef.get() != null) {
                        mergedRdap = rdapResultRef.get();
                    } else {
                        mergedRdap = new RdapResult(
                                RiskAnalyzer.RDAP_ERROR,
                                null,
                                null,
                                null,
                                Collections.emptyList()
                        );
                    }
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    mergedRdap = new RdapResult(
                            RiskAnalyzer.RDAP_ERROR,
                            null,
                            null,
                            null,
                            Collections.emptyList()
                    );
                }
            }

            OnlineAnalysisResult finalResult = new OnlineAnalysisResult(
                    apiResult.getRequestId(),
                    apiResult.getStatus(),
                    apiResult.getProvider(),
                    apiResult.getThreatTypes(),
                    apiResult.getCheckedAt() != null ? apiResult.getCheckedAt() : Instant.now().toString(),
                    apiResult.getErrorCode(),
                    mergedRdap
            );
            complete(finalResult, callback);
        });
    }

    private boolean isOnline() {
        if (connectivityManager == null) {
            return false;
        }
        Network activeNetwork = connectivityManager.getActiveNetwork();
        if (activeNetwork == null) {
            return false;
        }
        NetworkCapabilities caps = connectivityManager.getNetworkCapabilities(activeNetwork);
        return caps != null && caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET);
    }

    private void complete(OnlineAnalysisResult result, ThreatCallback callback) {
        OnlineAnalysisResult safeResult = (result != null && isFinalStatus(result.getStatus()))
                ? result
                : new OnlineAnalysisResult(
                result != null ? result.getRequestId() : "",
                OnlineStatus.API_ERROR,
                ThreatApiClient.DEFAULT_PROVIDER,
                Collections.emptyList(),
                Instant.now().toString(),
                "NON_FINAL_STATUS",
                result != null ? result.getRdapResult() : null
        );

        networkExecutor.postToMain(() -> callback.onResult(safeResult));
    }

    private boolean isFinalStatus(OnlineStatus status) {
        if (status == null) {
            return false;
        }
        switch (status) {
            case THREAT_FOUND:
            case NO_KNOWN_THREAT:
            case OFFLINE:
            case TIMEOUT:
            case API_ERROR:
                return true;
            case NOT_REQUESTED:
            case IN_PROGRESS:
            default:
                return false;
        }
    }

    @Override
    public void close() {
        networkExecutor.shutdown();
    }
}