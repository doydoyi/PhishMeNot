package edu.cit.alvarado.phishmenot;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.oidcLogin;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.Executors;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;
import org.springframework.test.web.servlet.request.RequestPostProcessor;

import edu.cit.alvarado.phishmenot.auth.GoogleProfile;
import edu.cit.alvarado.phishmenot.auth.UserAccountService;

/**
 * The real VirusTotal and Safe Browsing clients against a local HTTP server that can be slow or broken:
 * the connect/read timeouts apply, and the user always gets a verdict or a clear message, never a hang
 * or a 500.
 */
@SpringBootTest(properties = {
        "spring.http.client.read-timeout=1s",
        "app.virustotal.api-key=test-vt-key",
        "app.safe-browsing.api-key=test-gsb-key",
        "app.virustotal.poll-delay=0s"})
@AutoConfigureMockMvc
class ExternalServiceResilienceTest {

    /** What the fake services do: "ok", "slow" (longer than the read timeout) or "error" (HTTP 500/401). */
    static volatile String vtMode = "ok";
    static volatile String gsbMode = "ok";
    static final HttpServer server;

    static {
        try {
            server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
        server.setExecutor(Executors.newCachedThreadPool());
        server.createContext("/vt", ex -> respond(ex, vtMode, """
                {"data":{"attributes":{"last_analysis_stats":{"malicious":0,"suspicious":0,"harmless":70,"undetected":20,"timeout":0}}}}"""));
        server.createContext("/gsb", ex -> respond(ex, gsbMode, "{}"));
        server.start();
    }

    private static void respond(HttpExchange ex, String mode, String okBody) throws IOException {
        ex.getRequestBody().readAllBytes();
        try {
            if (mode.equals("slow")) {
                Thread.sleep(3000);
            }
            int code = switch (mode) { case "error" -> 500; case "unauthorized" -> 401; default -> 200; };
            byte[] body = (code == 200 ? okBody : "{\"error\":\"boom\"}").getBytes(StandardCharsets.UTF_8);
            ex.getResponseHeaders().add("Content-Type", "application/json");
            ex.sendResponseHeaders(code, body.length);
            ex.getResponseBody().write(body);
        } catch (InterruptedException | IOException ignored) {
            // the client gave up (timeout): nothing to send
        } finally {
            ex.close();
        }
    }

    @DynamicPropertySource
    static void urls(DynamicPropertyRegistry registry) {
        String base = "http://127.0.0.1:" + server.getAddress().getPort();
        registry.add("app.virustotal.base-url", () -> base + "/vt");
        registry.add("app.safe-browsing.base-url", () -> base + "/gsb");
    }

    @AfterAll
    static void stop() {
        server.stop(0);
    }

    @Autowired MockMvc mvc;
    @Autowired JdbcTemplate jdbc;
    @Autowired UserAccountService accounts;

    private static final RequestPostProcessor USER =
            oidcLogin().idToken(t -> t.subject("g-res")).authorities(new SimpleGrantedAuthority("ROLE_USER"));

    @BeforeEach
    void setUp() {
        TestData.reset(jdbc);
        accounts.registerOrLogin(new GoogleProfile("g-res", "res@example.com", true, "Resilience Tester", null));
        vtMode = "ok";
        gsbMode = "ok";
    }

    private ResultActions verify(String url) throws Exception {
        return mvc.perform(post("/api/verifications").with(USER).with(csrf())
                .contentType(MediaType.APPLICATION_JSON).content("{\"url\":\"" + url + "\"}"));
    }

    @Test
    void bothServicesWorking_fullVerdict() throws Exception {
        verify("https://fine.example.com/").andExpect(status().isOk())
                .andExpect(jsonPath("$.verdict").value("SAFE"))
                .andExpect(jsonPath("$.partialCheck").value(false));
    }

    @Test
    void bothServicesTooSlow_timeoutGivesFriendly503Quickly() throws Exception {
        vtMode = "slow";
        gsbMode = "slow";
        long start = System.nanoTime();
        verify("https://slow.example.com/")
                .andExpect(status().isServiceUnavailable())
                .andExpect(jsonPath("$.message").value(org.hamcrest.Matchers.containsString("try again")))
                .andExpect(jsonPath("$.trace").doesNotExist());
        long seconds = (System.nanoTime() - start) / 1_000_000_000;
        assertThat(seconds).as("read timeout (1s) must cut the 3s responses short").isLessThan(3);
        assertThat(jdbc.queryForObject("select count(*) from verifications", Long.class)).isZero(); // nothing bad saved
    }

    @Test
    void virusTotalSlow_partialVerdictFromSafeBrowsing() throws Exception {
        vtMode = "slow";
        verify("https://half-slow.example.com/").andExpect(status().isOk())
                .andExpect(jsonPath("$.partialCheck").value(true))
                .andExpect(jsonPath("$.vtTotalEngines").doesNotExist());
    }

    @Test
    void virusTotalServerError_partialVerdict() throws Exception {
        vtMode = "error";
        verify("https://vt-500.example.com/").andExpect(status().isOk())
                .andExpect(jsonPath("$.partialCheck").value(true));
    }

    @Test
    void safeBrowsingRejectsKey_partialVerdictFromVirusTotal() throws Exception {
        gsbMode = "unauthorized";
        verify("https://gsb-401.example.com/").andExpect(status().isOk())
                .andExpect(jsonPath("$.partialCheck").value(true))
                .andExpect(jsonPath("$.vtTotalEngines").value(90));
    }
}
