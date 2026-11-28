package com.team.safescan.util;

import android.os.Handler;
import android.os.Looper;

import java.util.Objects;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Bộ điều phối luồng nền và trả callback về Main Thread cho F3 (Threat Intelligence).
 */
public final class NetworkExecutor {

    private final ExecutorService executor;
    private final Handler mainHandler;

    public NetworkExecutor() {
        this(Executors.newCachedThreadPool(), new Handler(Looper.getMainLooper()));
    }

    public NetworkExecutor(ExecutorService executor, Handler mainHandler) {
        this.executor = Objects.requireNonNull(executor, "executor");
        this.mainHandler = Objects.requireNonNull(mainHandler, "mainHandler");
    }

    public void execute(Runnable task) {
        if (task != null && !executor.isShutdown()) {
            executor.execute(task);
        }
    }

    public void postToMain(Runnable task) {
        if (task != null) {
            mainHandler.post(task);
        }
    }

    public boolean isShutdown() {
        return executor.isShutdown();
    }

    public void shutdown() {
        if (!executor.isShutdown()) {
            executor.shutdownNow();
        }
    }
}