package edu.cit.alvarado.phishmenot;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.when;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.oidcLogin;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.patch;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.util.List;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.springframework.test.web.servlet.request.RequestPostProcessor;

import edu.cit.alvarado.phishmenot.auth.GoogleProfile;
import edu.cit.alvarado.phishmenot.auth.UserAccountService;
import edu.cit.alvarado.phishmenot.verification.ExternalServiceException;
import edu.cit.alvarado.phishmenot.verification.SafeBrowsingClient;
import edu.cit.alvarado.phishmenot.verification.SafeBrowsingResult;
import edu.cit.alvarado.phishmenot.verification.VirusTotalClient;
import edu.cit.alvarado.phishmenot.verification.VirusTotalResult;

/**
 * Hardening checklist tests for the core feature (link verification and scam reporting): valid request,
 * invalid request (400), unauthenticated (401), another user's record (404/403), external failure, and the
 * main business rules. Real-HTTP timeout tests are in ExternalServiceResilienceTest.
 */
@SpringBootTest
@AutoConfigureMockMvc
class CoreFeatureTest {

    @Autowired MockMvc mvc;
    @Autowired JdbcTemplate jdbc;
    @Autowired UserAccountService accounts;
    @MockitoBean SafeBrowsingClient safeBrowsing;
    @MockitoBean VirusTotalClient virusTotal;

    private static RequestPostProcessor as(String sub, String role) {
        return oidcLogin().idToken(t -> t.subject(sub)).authorities(new SimpleGrantedAuthority("ROLE_" + role));
    }

    private static final RequestPostProcessor OWNER = as("g-owner", "USER");
    private static final RequestPostProcessor INTRUDER = as("g-intruder", "USER");

    @BeforeEach
    void setUp() {
        TestData.reset(jdbc);
        accounts.registerOrLogin(new GoogleProfile("g-owner", "owner@example.com", true, "Owner", null));
        accounts.registerOrLogin(new GoogleProfile("g-intruder", "intruder@example.com", true, "Intruder", null));
        when(safeBrowsing.check(anyString())).thenReturn(new SafeBrowsingResult(List.of()));
        when(virusTotal.check(anyString())).thenReturn(new VirusTotalResult(0, 0, 90));
    }

    private ResultActions send(MockHttpServletRequestBuilder req, RequestPostProcessor who, String json) throws Exception {
        if (who != null) {
            req = req.with(who);
        }
        return mvc.perform(req.with(csrf()).contentType(MediaType.APPLICATION_JSON).content(json == null ? "" : json));
    }

    private Long ownersVerificationId() {
        return jdbc.queryForObject("select max(verification_id) from verifications", Long.class);
    }

    @Test
    void verifyLink_validRequest_returns200WithVerdict() throws Exception {
        when(virusTotal.check("https://bdo-login.example.com/")).thenReturn(new VirusTotalResult(6, 0, 90));
        send(post("/api/verifications"), OWNER, "{\"url\":\"bdo-login.example.com\"}")
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.verdict").value("MALICIOUS"))
                .andExpect(jsonPath("$.explanation").isNotEmpty())
                .andExpect(jsonPath("$.safetyTips").isNotEmpty());
        assertThat(jdbc.queryForObject("select count(*) from verifications", Long.class)).isEqualTo(1);
    }

    @Test
    void verifyLink_blankUrl_returns400WithFieldError() throws Exception {
        send(post("/api/verifications"), OWNER, "{\"url\":\"\"}")
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.fieldErrors.url").value("Please enter a link to check"));
        send(post("/api/verifications"), OWNER, "{\"url\":\"javascript:alert(1)\"}").andExpect(status().isBadRequest());
        assertThat(jdbc.queryForObject("select count(*) from verifications", Long.class)).isZero();
    }

    @Test
    void verifyLink_noSession_returns401() throws Exception {
        send(post("/api/verifications"), null, "{\"url\":\"https://example.com/\"}")
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.message").value("Please sign in to continue."));
    }

    @Test
    void deleteHistory_otherUsersEntry_returns404AndKeepsIt() throws Exception {
        send(post("/api/verifications"), OWNER, "{\"url\":\"https://private.example.com/\"}").andExpect(status().isOk());
        Long id = ownersVerificationId();
        send(delete("/api/verifications/" + id), INTRUDER, null).andExpect(status().isNotFound());
        assertThat(jdbc.queryForObject("select count(*) from verifications", Long.class)).isEqualTo(1);
    }

    @Test
    void history_otherUsersEntriesAreNeverListed() throws Exception {
        send(post("/api/verifications"), OWNER, "{\"url\":\"https://owner-only.example.com/\"}");
        mvc.perform(get("/api/verifications").with(INTRUDER))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalElements").value(0));
    }

    @Test
    void verifyLink_bothExternalServicesFail_returns503FriendlyMessageAndSavesNothing() throws Exception {
        when(virusTotal.check(anyString())).thenThrow(new ExternalServiceException("VirusTotal timed out"));
        when(safeBrowsing.check(anyString())).thenThrow(new ExternalServiceException("Safe Browsing unavailable"));
        send(post("/api/verifications"), OWNER, "{\"url\":\"https://down.example.com/\"}")
                .andExpect(status().isServiceUnavailable())
                .andExpect(jsonPath("$.message").value(org.hamcrest.Matchers.containsString("could not reach the threat-checking services")))
                .andExpect(jsonPath("$.message").value(org.hamcrest.Matchers.not(org.hamcrest.Matchers.containsString("timed out"))));
        assertThat(jdbc.queryForObject("select count(*) from scan_results", Long.class)).isZero();
    }

    @Test
    void submitReport_validRequest_returns201Pending() throws Exception {
        send(post("/api/reports"), OWNER, "{\"url\":\"https://gcash-claim.example.com/\",\"category\":\"FAKE_EWALLET\"}")
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.status").value("PENDING"));
    }

    @Test
    void submitReport_sameLinkTwice_returns409() throws Exception {
        send(post("/api/reports"), OWNER, "{\"url\":\"https://twice.example.com/\",\"category\":\"OTHER\"}").andExpect(status().isCreated());
        send(post("/api/reports"), OWNER, "{\"url\":\"twice.example.com\",\"category\":\"FAKE_BANK\"}")
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.message").value(org.hamcrest.Matchers.containsString("already reported")));
    }

    @Test
    void reviewReport_generalUser_returns403() throws Exception {
        send(post("/api/reports"), OWNER, "{\"url\":\"https://review-me.example.com/\",\"category\":\"OTHER\"}");
        Long reportId = jdbc.queryForObject("select max(report_id) from scam_reports", Long.class);
        send(patch("/api/admin/reports/" + reportId), INTRUDER, "{\"action\":\"APPROVE\"}").andExpect(status().isForbidden());
        assertThat(jdbc.queryForObject("select status from scam_reports where report_id = ?", String.class, reportId))
                .isEqualTo("PENDING");
    }

    @Test
    void publicList_guestSeesOnlyApprovedReports() throws Exception {
        send(post("/api/reports"), OWNER, "{\"url\":\"https://pending.example.com/\",\"category\":\"OTHER\"}");
        mvc.perform(get("/api/reports/public"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.items.length()").value(0));
    }
}
