package com.team.safescan.domain.analysis;

import com.team.safescan.domain.model.OfflineAnalysisResult;
import com.team.safescan.domain.model.OfflineStatus;
import com.team.safescan.domain.model.OnlineAnalysisResult;
import com.team.safescan.domain.model.OnlineStatus;
import com.team.safescan.domain.model.ScanReport;
import com.team.safescan.domain.model.ScanRequest;

import java.util.Collections;
import java.util.HashMap;
import java.util.Map;
import java.util.HashSet;
import java.util.Set;
import java.util.Objects;
import java.util.concurrent.Executor;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;

public final class ScanCoordinator implements AutoCloseable {
    @FunctionalInterface
    public interface ReportFactory {
        ScanReport buildReport(ScanRequest request, OfflineAnalysisResult offline,
                               OnlineAnalysisResult online);
    }

    private enum Stage { OFFLINE, CONSENT, ONLINE, REPORT }

    private static final class Session {
        final ScanRequest request;
        final ScanFlowCallback callback;
        Stage stage = Stage.OFFLINE;
        OfflineAnalysisResult offline;
        ScheduledFuture<?> timeout;

        Session(ScanRequest request, ScanFlowCallback callback) {
            this.request = request;
            this.callback = callback;
        }
    }

    private final OfflineAnalyzer offlineAnalyzer;
    private final ThreatChecker threatChecker;
    private final ReportFactory reportBuilder;
    private final ScheduledExecutorService executor;
    private final Executor callbackExecutor;
    private final long timeoutMs;
    private final Map<String, Session> sessions = new HashMap<>();
    private final Map<String, ScanReport> pendingReports = new HashMap<>();
    private final Set<String> completedRequests = new HashSet<>();
    private boolean closed;

    public ScanCoordinator(OfflineAnalyzer offlineAnalyzer, ThreatChecker threatChecker,
                           ReportFactory reportBuilder, ScheduledExecutorService executor,
                           Executor callbackExecutor) {
        this(offlineAnalyzer, threatChecker, reportBuilder, executor, callbackExecutor, 30000);
    }

    public ScanCoordinator(OfflineAnalyzer offlineAnalyzer, ThreatChecker threatChecker,
                           ReportFactory reportBuilder, ScheduledExecutorService executor,
                           Executor callbackExecutor, long timeoutMs) {
        this.offlineAnalyzer = Objects.requireNonNull(offlineAnalyzer);
        this.threatChecker = threatChecker;
        this.reportBuilder = reportBuilder;
        this.executor = Objects.requireNonNull(executor);
        this.callbackExecutor = Objects.requireNonNull(callbackExecutor);
        if (timeoutMs <= 0) throw new IllegalArgumentException("timeoutMs");
        this.timeoutMs = timeoutMs;
    }

    public synchronized boolean hasReportBuilder() { return reportBuilder != null; }
    public synchronized boolean hasThreatChecker() { return threatChecker != null; }

    public synchronized void startScan(ScanRequest request, ScanFlowCallback callback) {
        Objects.requireNonNull(request);
        Objects.requireNonNull(callback);
        if (closed || sessions.containsKey(request.getRequestId())
                || completedRequests.contains(request.getRequestId())) return;
        Session session = new Session(request.withOnlineConsent(false), callback);
        sessions.put(request.getRequestId(), session);
        executor.execute(() -> runOffline(session));
    }

    private void runOffline(Session session) {
        try {
            OfflineAnalysisResult result = offlineAnalyzer.analyze(session.request);
            if (result == null || !session.request.getRequestId().equals(result.getRequestId())) {
                fail(session, "Không thể xác định kết quả phân tích.");
                return;
            }
            synchronized (this) {
                if (!active(session, Stage.OFFLINE)) return;
                session.offline = result;
                session.stage = Stage.CONSENT;
            }
            callbackExecutor.execute(() -> {
                synchronized (this) {
                    if (!active(session, Stage.CONSENT)) return;
                }
                session.callback.onOfflineReady(session.request, result);
            });
        } catch (RuntimeException e) {
            fail(session, "Không thể phân tích liên kết. Vui lòng thử lại.");
        }
    }

    public synchronized void continueAfterConsent(ScanRequest request, OfflineAnalysisResult offline,
                                                  ScanFlowCallback callback) {
        Objects.requireNonNull(request);
        Session session = sessions.get(request.getRequestId());
        if (session == null || !active(session, Stage.CONSENT) || session.callback != callback) return;
        if (offline != session.offline || offline.getOfflineStatus() == OfflineStatus.INVALID_URL
                || !session.request.getRawInput().equals(request.getRawInput())
                || session.request.getInputSource() != request.getInputSource()
                || !session.request.getSubmittedAt().equals(request.getSubmittedAt())) {
            fail(session, "Yêu cầu phân tích không hợp lệ.");
            return;
        }
        if (reportBuilder == null || (request.isOnlineConsent() && threatChecker == null)) {
            fail(session, "Không thể thực hiện yêu cầu kiểm tra.");
            return;
        }
        ScanRequest approved = session.request.withOnlineConsent(request.isOnlineConsent());
        session.stage = Stage.ONLINE;
        if (!approved.isOnlineConsent()) {
            finishOnline(session, approved, OnlineAnalysisResult.notRequested(approved.getRequestId()));
            return;
        }
        session.timeout = executor.schedule(() -> finishOnline(session, approved,
                failureResult(approved, OnlineStatus.TIMEOUT, "TIMEOUT")), timeoutMs, TimeUnit.MILLISECONDS);
        executor.execute(() -> {
            synchronized (this) {
                if (!active(session, Stage.ONLINE)) return;
            }
            try {
                threatChecker.check(approved, session.offline.getRegisteredDomain(),
                        online -> acceptOnline(session, approved, online));
            } catch (RuntimeException e) {
                finishOnline(session, approved, failureResult(approved, OnlineStatus.API_ERROR, "CHECK_FAILED"));
            }
        });
    }

    private void acceptOnline(Session session, ScanRequest request, OnlineAnalysisResult online) {
        if (online != null && online.getStatus() == OnlineStatus.IN_PROGRESS) return;
        if (online == null || !request.getRequestId().equals(online.getRequestId())
                || online.getStatus() == OnlineStatus.NOT_REQUESTED) {
            online = failureResult(request, OnlineStatus.API_ERROR, "INVALID_RESULT");
        }
        finishOnline(session, request, online);
    }

    private synchronized void finishOnline(Session session, ScanRequest request, OnlineAnalysisResult online) {
        if (!active(session, Stage.ONLINE)) return;
        session.stage = Stage.REPORT;
        if (session.timeout != null) session.timeout.cancel(false);
        executor.execute(() -> complete(session, request, online));
    }

    private void complete(Session session, ScanRequest request, OnlineAnalysisResult online) {
        try {
            synchronized (this) {
                if (!active(session, Stage.REPORT)) return;
            }
            ScanReport report = Objects.requireNonNull(reportBuilder.buildReport(request, session.offline, online));
            callbackExecutor.execute(() -> {
                synchronized (this) {
                    if (!active(session, Stage.REPORT)) return;
                    if (pendingReports.containsKey(report.getReportId())) {
                        fail(session, "Không thể tạo báo cáo.");
                        return;
                    }
                    pendingReports.put(report.getReportId(), report);
                    completedRequests.add(request.getRequestId());
                    sessions.remove(request.getRequestId());
                }
                session.callback.onReportReady(report.getReportId());
            });
        } catch (RuntimeException e) {
            fail(session, "Không thể tạo báo cáo. Vui lòng thử lại.");
        }
    }

    private static OnlineAnalysisResult failureResult(ScanRequest request, OnlineStatus status, String code) {
        return new OnlineAnalysisResult(request.getRequestId(), status, null,
                Collections.emptyList(), null, code, null);
    }

    private synchronized boolean active(Session session, Stage stage) {
        return !closed && sessions.get(session.request.getRequestId()) == session && session.stage == stage;
    }

    private synchronized void fail(Session session, String message) {
        if (closed || sessions.get(session.request.getRequestId()) != session) return;
        if (session.timeout != null) session.timeout.cancel(false);
        sessions.remove(session.request.getRequestId());
        callbackExecutor.execute(() -> session.callback.onError(session.request.getRequestId(), message));
    }

    public synchronized void cancel(String requestId) {
        Session session = sessions.remove(requestId);
        if (session != null && session.timeout != null) session.timeout.cancel(false);
    }

    public synchronized ScanReport getPendingReport(String reportId) { return pendingReports.get(reportId); }
    public synchronized void releasePendingReport(String reportId) { pendingReports.remove(reportId); }

    @Override public synchronized void close() {
        closed = true;
        for (Session session : sessions.values()) {
            if (session.timeout != null) session.timeout.cancel(false);
        }
        sessions.clear();
        pendingReports.clear();
        completedRequests.clear();
        executor.shutdownNow();
    }
}
