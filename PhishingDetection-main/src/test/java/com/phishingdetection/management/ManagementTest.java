package com.phishingdetection.management;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import com.phishingdetection.SampleData;
import com.phishingdetection.detection.RiskLevel;
import com.phishingdetection.detection.RuleBasedDetector;
import com.phishingdetection.detection.SimulatedMLDetector;
import com.phishingdetection.models.DetectionResult;
import com.phishingdetection.models.EmailMessage;
import com.phishingdetection.models.SecurityAlert;

public class ManagementTest {

    private ResultRepository repository;
    private AlertManager alertManager;
    private DetectionEngine engine;

    // Runs before every test, so each test starts with a clean engine.
    @BeforeEach
    void setUp() {
        repository = new ResultRepository();
        alertManager = new AlertManager();
        engine = new DetectionEngine(new RuleBasedDetector(), repository, alertManager);
    }

    // sample 0 = LOW, 1 = MEDIUM, 2 = HIGH, 3 = CRITICAL (rule-based)
    private EmailMessage sample(int index) {
        return SampleData.samples().get(index);
    }

    // ---------------- DetectionEngine ----------------

    @Test
    void engineReturnsResultWithRuleBasedStrategy() {
        DetectionResult r = engine.analyze(sample(3));
        assertEquals("RuleBasedDetector", r.getAssessment().getStrategyName());
        assertEquals(RiskLevel.CRITICAL, r.getAssessment().getLevel());
    }

    @Test
    void engineReturnsResultWithSimulatedMlStrategy() {
        engine.setStrategy(new SimulatedMLDetector());
        DetectionResult r = engine.analyze(sample(3));
        assertEquals("SimulatedMLDetector", r.getAssessment().getStrategyName());
    }

    @Test
    void strategyCanBeSwappedAtRuntime() {
        assertEquals("RuleBasedDetector", engine.getStrategy().getName());
        engine.setStrategy(new SimulatedMLDetector());
        assertEquals("SimulatedMLDetector", engine.getStrategy().getName());
    }

    @Test
    void engineRejectsNullEmail() {
        assertThrows(IllegalArgumentException.class, () -> engine.analyze(null));
    }

    @Test
    void engineRejectsNullStrategy() {
        assertThrows(IllegalArgumentException.class, () -> engine.setStrategy(null));
    }

    @Test
    void analyzeAllReturnsOneResultPerEmail() {
        assertEquals(4, engine.analyzeAll(SampleData.samples()).size());
    }

    // ---------------- ResultRepository ----------------

    @Test
    void engineSavesEveryResult() {
        engine.analyzeAll(SampleData.samples());
        assertEquals(4, repository.size());
        assertEquals(4, repository.getAll().size());
    }

    @Test
    void repositoryCanFilterByLevel() {
        engine.analyzeAll(SampleData.samples());
        assertEquals(1, repository.getByLevel(RiskLevel.LOW).size());
        assertEquals(1, repository.getByLevel(RiskLevel.CRITICAL).size());
    }

    @Test
    void repositoryRejectsNullResult() {
        assertThrows(IllegalArgumentException.class, () -> repository.save(null));
    }

    // ---------------- AlertManager ----------------

    @Test
    void lowRiskEmailCreatesNoAlert() {
        engine.analyze(sample(0));
        assertTrue(alertManager.getAllAlerts().isEmpty());
    }

    @Test
    void mediumHighAndCriticalCreateAlerts() {
        engine.analyze(sample(1));
        engine.analyze(sample(2));
        engine.analyze(sample(3));
        assertEquals(3, alertManager.getAllAlerts().size());
    }

    @Test
    void newAlertStartsWithStatusNew() {
        engine.analyze(sample(3));
        assertEquals(AlertStatus.NEW, alertManager.getAllAlerts().get(0).getStatus());
    }

    @Test
    void alertCanBeMarkedReviewed() {
        engine.analyze(sample(3));
        assertTrue(alertManager.markReviewed(1));
        assertEquals(AlertStatus.REVIEWED, alertManager.findById(1).getStatus());
    }

    @Test
    void alertCanBeDismissed() {
        engine.analyze(sample(3));
        assertTrue(alertManager.dismiss(1));
        assertEquals(AlertStatus.DISMISSED, alertManager.findById(1).getStatus());
    }

    @Test
    void alertsCanBeFilteredByStatus() {
        engine.analyze(sample(2));
        engine.analyze(sample(3));
        alertManager.dismiss(1);
        assertEquals(1, alertManager.getAlertsByStatus(AlertStatus.DISMISSED).size());
        assertEquals(1, alertManager.getAlertsByStatus(AlertStatus.NEW).size());
    }

    @Test
    void unknownAlertIdIsHandledClearly() {
        assertFalse(alertManager.markReviewed(99));
        assertFalse(alertManager.dismiss(99));
        assertNull(alertManager.findById(99));
    }

    @Test
    void alertIdsAreUnique() {
        engine.analyze(sample(2));
        engine.analyze(sample(3));
        SecurityAlert first = alertManager.findById(1);
        SecurityAlert second = alertManager.findById(2);
        assertNotNull(first);
        assertNotNull(second);
    }

    @Test
    void alertManagerRejectsNullResult() {
        assertThrows(IllegalArgumentException.class, () -> alertManager.createAlertIfNeeded(null));
    }
}