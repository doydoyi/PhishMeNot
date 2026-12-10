package edu.cit.alvarado.phishmenot;

import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.oidcLogin;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;
import org.springframework.test.web.servlet.request.RequestPostProcessor;

import edu.cit.alvarado.phishmenot.auth.GoogleProfile;
import edu.cit.alvarado.phishmenot.auth.UserAccountService;

/** Every API error is the same JSON shape with the right status code and no internal details. */
@SpringBootTest
@AutoConfigureMockMvc
class ErrorHandlingTest {

    @Autowired org.springframework.jdbc.core.JdbcTemplate jdbc;
    @Autowired MockMvc mvc;
    @Autowired UserAccountService accounts;

    private static final RequestPostProcessor USER =
            oidcLogin().idToken(t -> t.subject("g-err")).authorities(new SimpleGrantedAuthority("ROLE_USER"));

    @BeforeEach
    void user() {
        TestData.reset(jdbc);
        accounts.registerOrLogin(new GoogleProfile("g-err", "err@example.com", true, "Error Tester", null));
    }

    private static void consistentJson(ResultActions r, int status) throws Exception {
        r.andExpect(status().is(status))
                .andExpect(jsonPath("$.status").value(status))
                .andExpect(jsonPath("$.message").isString())
                .andExpect(jsonPath("$.path").isString())
                .andExpect(jsonPath("$.trace").doesNotExist())
                .andExpect(jsonPath("$.exception").doesNotExist());
    }

    @Test
    void unknownApiPathIs404Json() throws Exception {
        consistentJson(mvc.perform(get("/api/does-not-exist").with(USER)), 404);
    }

    @Test
    void wrongHttpMethodIs405Json() throws Exception {
        consistentJson(mvc.perform(get("/api/reports").with(USER)), 405);
    }

    @Test
    void wrongContentTypeIs415Json() throws Exception {
        consistentJson(mvc.perform(post("/api/verifications").with(USER).with(csrf())
                .contentType(MediaType.TEXT_PLAIN).content("https://example.com")), 415);
    }

    @Test
    void malformedJsonAndBadParametersAre400Json() throws Exception {
        consistentJson(mvc.perform(post("/api/verifications").with(USER).with(csrf())
                .contentType(MediaType.APPLICATION_JSON).content("{\"url\": ")), 400);
        consistentJson(mvc.perform(get("/api/verifications").param("verdict", "NOT_A_VERDICT").with(USER)), 400);
    }

    @Test
    void unauthenticatedAndForbiddenAreJsonToo() throws Exception {
        consistentJson(mvc.perform(get("/api/verifications")), 401);
        consistentJson(mvc.perform(get("/api/admin/statistics").with(USER)), 403);
    }
}
