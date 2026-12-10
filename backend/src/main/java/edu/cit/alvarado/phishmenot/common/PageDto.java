package edu.cit.alvarado.phishmenot.common;

import java.util.List;

import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Pageable;

/** One page of a list endpoint. */
public record PageDto<T>(List<T> items, int page, int size, long totalElements, int totalPages) {

    public static final int MAX_SIZE = 50;

    public static <T> PageDto<T> of(Page<T> page) {
        return new PageDto<>(page.getContent(), page.getNumber(), page.getSize(), page.getTotalElements(), page.getTotalPages());
    }

    /** Validated page request: page >= 0, 1 <= size <= 50. */
    public static Pageable request(int page, int size) {
        if (page < 0 || size < 1) {
            throw new IllegalArgumentException("page must be >= 0 and size >= 1");
        }
        return PageRequest.of(page, Math.min(size, MAX_SIZE));
    }
}
