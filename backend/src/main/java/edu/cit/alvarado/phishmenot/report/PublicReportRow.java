package edu.cit.alvarado.phishmenot.report;

import java.time.LocalDateTime;

/** One approved URL in the public list, grouped in the database (see ScamReportRepository.findApprovedGroups). */
public record PublicReportRow(String urlHash, String normalizedUrl, long reportCount, LocalDateTime firstReportedAt,
        LocalDateTime approvedAt) {
}
