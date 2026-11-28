package com.team.safescan.data.repository;

import com.team.safescan.domain.model.ScanReport;
import java.util.List;

public interface ReportRepository {
    void saveLocal(ScanReport report);
    void delete(String reportId);
    List<ScanReport> getHistory();
    ScanReport findById(String reportId);
    void deleteAll();
    void syncSelected(String reportId);
}
