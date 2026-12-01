package com.phishingdetection.management;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

import com.phishingdetection.detection.RiskLevel;
import com.phishingdetection.models.DetectionResult;
import com.phishingdetection.models.SecurityAlert;

/** Creates security alerts for risky results and lets the user review or dismiss them. */
public class AlertManager {

    /** Results at this level or higher (MEDIUM, HIGH, CRITICAL) create an alert. */
    private static final RiskLevel ALERT_THRESHOLD = RiskLevel.MEDIUM;

    private final List<SecurityAlert> alerts = new ArrayList<>();
    private int nextId = 1;

    /** Creates an alert if the result is risky enough. Returns the alert, or null if no alert was needed. */
    public SecurityAlert createAlertIfNeeded(DetectionResult result) {
        if (result == null) {
            throw new IllegalArgumentException("result must not be null");
        }
        if (result.getAssessment().getLevel().compareTo(ALERT_THRESHOLD) < 0) {
            return null;   // LOW risk: no alert
        }
        SecurityAlert alert = new SecurityAlert(nextId, result);
        nextId++;
        alerts.add(alert);
        return alert;
    }

    public List<SecurityAlert> getAllAlerts() {
        return Collections.unmodifiableList(alerts);
    }

    public List<SecurityAlert> getAlertsByStatus(AlertStatus status) {
        List<SecurityAlert> found = new ArrayList<>();
        for (SecurityAlert a : alerts) {
            if (a.getStatus() == status) {
                found.add(a);
            }
        }
        return found;
    }

    /** Returns the alert with this id, or null if there is none. */
    public SecurityAlert findById(int id) {
        for (SecurityAlert a : alerts) {
            if (a.getId() == id) {
                return a;
            }
        }
        return null;
    }

    /** Returns true if the alert was found and updated, false if the id is unknown. */
    public boolean markReviewed(int id) {
        return changeStatus(id, AlertStatus.REVIEWED);
    }

    /** Returns true if the alert was found and updated, false if the id is unknown. */
    public boolean dismiss(int id) {
        return changeStatus(id, AlertStatus.DISMISSED);
    }

    private boolean changeStatus(int id, AlertStatus newStatus) {
        SecurityAlert alert = findById(id);
        if (alert == null) {
            return false;
        }
        alert.setStatus(newStatus);
        return true;
    }
}