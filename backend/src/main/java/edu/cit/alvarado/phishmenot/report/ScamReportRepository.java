package edu.cit.alvarado.phishmenot.report;

import java.util.List;
import java.util.Optional;

import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;

import edu.cit.alvarado.phishmenot.user.User;

public interface ScamReportRepository extends JpaRepository<ScamReport, Long> {

    boolean existsByReporterAndUrlHash(User reporter, String urlHash);

    Page<ScamReport> findByReporterOrderByCreatedAtDescReportIdDesc(User reporter, Pageable pageable);

    @Query(value = "select r from ScamReport r join fetch r.reporter left join fetch r.reviewedBy where r.status = :status order by r.createdAt asc, r.reportId asc",
            countQuery = "select count(r) from ScamReport r where r.status = :status")
    Page<ScamReport> findByStatusWithPeople(ReportStatus status, Pageable pageable);

    /**
     * Approved reports grouped by URL, newest approval first, optionally filtered by URL text and category
     * (FR-032, FR-034, FR-037). Grouping and paging happen in the database.
     */
    @Query(value = """
            select new edu.cit.alvarado.phishmenot.report.PublicReportRow(
                r.urlHash, r.normalizedUrl, count(r), min(r.createdAt), max(r.reviewedAt))
            from ScamReport r
            where r.status = edu.cit.alvarado.phishmenot.report.ReportStatus.APPROVED
              and (:category is null or r.category = :category)
              and (:q = '' or lower(r.normalizedUrl) like concat('%', :q, '%'))
            group by r.urlHash, r.normalizedUrl
            order by max(r.reviewedAt) desc""",
            countQuery = """
            select count(distinct r.urlHash) from ScamReport r
            where r.status = edu.cit.alvarado.phishmenot.report.ReportStatus.APPROVED
              and (:category is null or r.category = :category)
              and (:q = '' or lower(r.normalizedUrl) like concat('%', :q, '%'))""")
    Page<PublicReportRow> findApprovedGroups(ReportCategory category, String q, Pageable pageable);

    Optional<ScamReport> findFirstByUrlHashAndStatusOrderByReviewedAtDesc(String urlHash, ReportStatus status);

    @Query("select r.status, count(r) from ScamReport r group by r.status")
    List<Object[]> countByStatus();
}
