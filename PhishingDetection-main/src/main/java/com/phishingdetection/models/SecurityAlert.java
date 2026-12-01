package com.phishingdetection.models;

import java.time.LocalDateTime;

import com.phishingdetection.management.AlertStatus;

/** A warning raised for a risky email. The user can review it or dismiss it. */
public class SecurityAlert {

    private final int id;
    private final DetectionResult result;
    private final LocalDateTime createdAt;
    private AlertStatus status;

    public SecurityAlert(int id, DetectionResult result) {
        if (result == null) {
            throw new IllegalArgumentException("result must not be null");
        }
        this.id = id;
        this.result = result;
        this.createdAt = LocalDateTime.now();
        this.status = AlertStatus.NEW;   // every alert starts as NEW
    }

    public int getId()                  { return id; }
    public DetectionResult getResult()  { return result; }
    public LocalDateTime getCreatedAt() { return createdAt; }
    public AlertStatus getStatus()      { return status; }

    public void setStatus(AlertStatus status) {
        if (status == null) {
            throw new IllegalArgumentException("status must not be null");
        }
        this.status = status;
    }
}