package com.phishingdetection.management;

import java.util.ArrayList;
import java.util.List;

import com.phishingdetection.detection.DetectionStrategy;
import com.phishingdetection.detection.RiskAssessment;
import com.phishingdetection.models.DetectionResult;
import com.phishingdetection.models.EmailMessage;

/**
 * The connector of the application. For each email it:
 * 1) asks the current detection strategy for a risk assessment,
 * 2) wraps it in a DetectionResult and saves it,
 * 3) asks the AlertManager to create an alert if the risk is high enough.
 */
public class DetectionEngine {

    private DetectionStrategy strategy;
    private final ResultRepository repository;
    private final AlertManager alertManager;

    public DetectionEngine(DetectionStrategy strategy, ResultRepository repository, AlertManager alertManager) {
        if (repository == null || alertManager == null) {
            throw new IllegalArgumentException("repository and alertManager must not be null");
        }
        setStrategy(strategy);
        this.repository = repository;
        this.alertManager = alertManager;
    }

    /** Switch the detection approach at any time (rule-based, simulated ML, ...). */
    public void setStrategy(DetectionStrategy strategy) {
        if (strategy == null) {
            throw new IllegalArgumentException("strategy must not be null");
        }
        this.strategy = strategy;
    }

    public DetectionStrategy getStrategy() {
        return strategy;
    }

    public DetectionResult analyze(EmailMessage email) {
        if (email == null) {
            throw new IllegalArgumentException("email must not be null");
        }
        RiskAssessment assessment = strategy.assess(email);
        DetectionResult result = new DetectionResult(email, assessment);
        repository.save(result);
        alertManager.createAlertIfNeeded(result);
        return result;
    }

    public List<DetectionResult> analyzeAll(List<EmailMessage> emails) {
        if (emails == null) {
            throw new IllegalArgumentException("emails must not be null");
        }
        List<DetectionResult> results = new ArrayList<>();
        for (EmailMessage email : emails) {
            results.add(analyze(email));
        }
        return results;
    }
}