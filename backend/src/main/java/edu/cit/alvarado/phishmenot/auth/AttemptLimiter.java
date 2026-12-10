package edu.cit.alvarado.phishmenot.auth;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Counts attempts per key (an email address) in a sliding time window, to slow down password guessing
 * and reset-email flooding.
 */
// shortcut: in-memory and per server instance; move to a shared store (e.g. Redis) when running several instances
public class AttemptLimiter {

    private final int maxAttempts;
    private final Duration window;
    private final Clock clock;
    private final Map<String, Deque<Instant>> attempts = new ConcurrentHashMap<>();

    public AttemptLimiter(int maxAttempts, Duration window, Clock clock) {
        this.maxAttempts = maxAttempts;
        this.window = window;
        this.clock = clock;
    }

    /** True when the key already used up its attempts in the current window. */
    public boolean isBlocked(String key) {
        Deque<Instant> times = attempts.get(normalize(key));
        if (times == null) {
            return false;
        }
        synchronized (times) {
            prune(times);
            return times.size() >= maxAttempts;
        }
    }

    public void record(String key) {
        Deque<Instant> times = attempts.computeIfAbsent(normalize(key), k -> new ArrayDeque<>());
        synchronized (times) {
            prune(times);
            times.addLast(clock.instant());
        }
    }

    /** Records an attempt if allowed; returns false (and records nothing) when the limit is reached. */
    public boolean tryAcquire(String key) {
        Deque<Instant> times = attempts.computeIfAbsent(normalize(key), k -> new ArrayDeque<>());
        synchronized (times) {
            prune(times);
            if (times.size() >= maxAttempts) {
                return false;
            }
            times.addLast(clock.instant());
            return true;
        }
    }

    public void reset(String key) {
        attempts.remove(normalize(key));
    }

    public Duration window() {
        return window;
    }

    private void prune(Deque<Instant> times) {
        Instant cutoff = clock.instant().minus(window);
        while (!times.isEmpty() && times.peekFirst().isBefore(cutoff)) {
            times.removeFirst();
        }
    }

    private static String normalize(String key) {
        return key == null ? "" : key.trim().toLowerCase(Locale.ROOT);
    }
}
