package edu.cit.alvarado.phishmenot;

import java.util.List;

import org.springframework.jdbc.core.JdbcTemplate;

/** Clears every table in foreign-key order, so test classes do not depend on the order they run in. */
final class TestData {

    private TestData() {
    }

    static void reset(JdbcTemplate jdbc) {
        for (String table : List.of("scam_reports", "verifications", "scan_results", "password_reset_tokens", "users")) {
            jdbc.update("delete from " + table);
        }
    }
}
