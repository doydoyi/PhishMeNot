package edu.cit.alvarado.phishmenot.report;


import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import edu.cit.alvarado.phishmenot.common.ApiException;
import edu.cit.alvarado.phishmenot.common.PageDto;
import edu.cit.alvarado.phishmenot.report.ReportDtos.MyReportDto;
import edu.cit.alvarado.phishmenot.report.ReportDtos.PublicReportDto;
import edu.cit.alvarado.phishmenot.user.User;
import edu.cit.alvarado.phishmenot.verification.ScanResultRepository;
import edu.cit.alvarado.phishmenot.verification.UrlNormalizer;

/** Scam link reporting and the public list of approved reports (SRS Feature 4). */
@Service
public class ReportService {

    private final ScamReportRepository reports;
    private final ScanResultRepository scanResults;
    private final UrlNormalizer normalizer;

    public ReportService(ScamReportRepository reports, ScanResultRepository scanResults, UrlNormalizer normalizer) {
        this.reports = reports;
        this.scanResults = scanResults;
        this.normalizer = normalizer;
    }

    /** Files a PENDING report (FR-029 to FR-031); a user may report the same URL only once (FR-035). */
    @Transactional
    public MyReportDto submit(User reporter, String url, ReportCategory category, String description) {
        String normalized = normalizer.normalize(url);
        String hash = normalizer.hash(normalized);
        if (reports.existsByReporterAndUrlHash(reporter, hash)) {
            throw new ApiException(HttpStatus.CONFLICT, "You have already reported this link. You can follow its status under My reports.");
        }
        String text = description == null || description.isBlank() ? null : description.trim();
        ScamReport report = new ScamReport(reporter, scanResults.findFirstByUrlHashOrderByCheckedAtDesc(hash).orElse(null),
                normalized, hash, category, text);
        try {
            return MyReportDto.from(reports.saveAndFlush(report));
        } catch (DataIntegrityViolationException e) {
            throw new ApiException(HttpStatus.CONFLICT, "You have already reported this link.");
        }
    }

    @Transactional(readOnly = true)
    public PageDto<MyReportDto> myReports(User reporter, int page, int size) {
        return PageDto.of(reports.findByReporterOrderByCreatedAtDescReportIdDesc(reporter, PageDto.request(page, size))
                .map(MyReportDto::from));
    }

    /**
     * Approved reports grouped by URL, newest approval first, with how many users reported each URL
     * (FR-032, FR-033, FR-034, FR-037). Viewable without signing in; paged in the database.
     */
    @Transactional(readOnly = true)
    public PageDto<PublicReportDto> publicReports(String query, ReportCategory category, int page, int size) {
        String q = query == null ? "" : query.trim().toLowerCase();
        return PageDto.of(reports.findApprovedGroups(category, q, PageDto.request(page, size)).map(row -> {
            ReportCategory shown = category != null ? category
                    : reports.findFirstByUrlHashAndStatusOrderByReviewedAtDesc(row.urlHash(), ReportStatus.APPROVED)
                            .map(ScamReport::getCategory).orElse(ReportCategory.OTHER);
            return new PublicReportDto(ScamReport.defang(row.normalizedUrl()), shown, row.reportCount(),
                    row.firstReportedAt(), row.approvedAt());
        }));
    }
}
