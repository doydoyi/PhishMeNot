package edu.cit.alvarado.phishmenot;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.options;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.concurrent.atomic.AtomicReference;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;

import edu.cit.alvarado.phishmenot.auth.AttemptLimiter;
import edu.cit.alvarado.phishmenot.auth.PasswordResetMailer;

/** Brute-force and flooding limits, CORS restricted to the frontend origin, and security headers. */
@SpringBootTest
@AutoConfigureMockMvc
class SecurityHardeningTest {

    @Autowired MockMvc mvc;
    @Autowired JdbcTemplate jdbc;
    @MockitoBean PasswordResetMailer mailer;

    @BeforeEach
    void clean() {
        TestData.reset(jdbc);
    }

    private ResultActions post(String url, String json) throws Exception {
        return mvc.perform(org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post(url)
                .with(csrf()).contentType(MediaType.APPLICATION_JSON).content(json));
    }

    private void register(String email) throws Exception {
        post("/api/auth/register", """
                {"name":"Lock Test","email":"%s","password":"secret123","confirmPassword":"secret123"}""".formatted(email))
                .andExpect(status().isCreated());
    }

    @Test
    void loginIsLockedAfterFiveFailuresEvenWithTheRightPassword() throws Exception {
        register("lock@example.com");
        for (int i = 0; i < 5; i++) {
            post("/api/auth/login", "{\"email\":\"lock@example.com\",\"password\":\"wrong-pass" + i + "\"}")
                    .andExpect(status().isUnauthorized());
        }
        post("/api/auth/login", "{\"email\":\"LOCK@example.com\",\"password\":\"secret123\"}")
                .andExpect(status().isTooManyRequests())
                .andExpect(jsonPath("$.message").value(org.hamcrest.Matchers.containsString("Too many failed sign-in attempts")));

        register("other@example.com"); // the lock is per email
        post("/api/auth/login", "{\"email\":\"other@example.com\",\"password\":\"secret123\"}").andExpect(status().isOk());
    }

    @Test
    void successfulLoginClearsEarlierFailures() throws Exception {
        register("ok@example.com");
        for (int i = 0; i < 4; i++) {
            post("/api/auth/login", "{\"email\":\"ok@example.com\",\"password\":\"bad" + i + "\"}").andExpect(status().isUnauthorized());
        }
        post("/api/auth/login", "{\"email\":\"ok@example.com\",\"password\":\"secret123\"}").andExpect(status().isOk());
        post("/api/auth/login", "{\"email\":\"ok@example.com\",\"password\":\"bad-again\"}").andExpect(status().isUnauthorized());
        post("/api/auth/login", "{\"email\":\"ok@example.com\",\"password\":\"secret123\"}").andExpect(status().isOk());
    }

    @Test
    void resetEmailsAreLimitedButTheReplyDoesNotChange() throws Exception {
        register("flood@example.com");
        for (int i = 0; i < 5; i++) {
            post("/api/auth/forgot-password", "{\"email\":\"flood@example.com\"}")
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.message").value(org.hamcrest.Matchers.startsWith("If an account exists")));
        }
        verify(mailer, times(3)).sendResetLink(eq("flood@example.com"), anyString(), anyString(), anyLong());
    }

    @Test
    void attemptWindowExpires() {
        AtomicReference<Instant> now = new AtomicReference<>(Instant.parse("2026-12-10T00:00:00Z"));
        Clock clock = new Clock() {
            public ZoneOffset getZone() { return ZoneOffset.UTC; }
            public Clock withZone(java.time.ZoneId zone) { return this; }
            public Instant instant() { return now.get(); }
        };
        AttemptLimiter limiter = new AttemptLimiter(2, Duration.ofMinutes(15), clock);
        assertThat(limiter.tryAcquire("a@example.com")).isTrue();
        assertThat(limiter.tryAcquire("A@example.com ")).isTrue();
        assertThat(limiter.tryAcquire("a@example.com")).isFalse();
        now.set(now.get().plus(Duration.ofMinutes(16)));
        assertThat(limiter.isBlocked("a@example.com")).isFalse();
    }

    @Test
    void corsAllowsOnlyTheFrontendOrigin() throws Exception {
        mvc.perform(options("/api/verifications").header("Origin", "http://localhost:5173")
                        .header("Access-Control-Request-Method", "POST"))
                .andExpect(status().isOk())
                .andExpect(header().string("Access-Control-Allow-Origin", "http://localhost:5173"))
                .andExpect(header().string("Access-Control-Allow-Credentials", "true"));
        mvc.perform(options("/api/verifications").header("Origin", "https://evil.example.com")
                        .header("Access-Control-Request-Method", "POST"))
                .andExpect(status().isForbidden())
                .andExpect(header().doesNotExist("Access-Control-Allow-Origin"));
    }

    @Test
    void securityHeadersAreSent() throws Exception {
        mvc.perform(get("/api/health"))
                .andExpect(header().string("X-Content-Type-Options", "nosniff"))
                .andExpect(header().string("X-Frame-Options", "DENY"))
                .andExpect(header().string("Referrer-Policy", "strict-origin-when-cross-origin"));
    }
}
