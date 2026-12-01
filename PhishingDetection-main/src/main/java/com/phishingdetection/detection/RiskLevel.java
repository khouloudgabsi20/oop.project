package com.phishingdetection.detection;

public enum RiskLevel {
    LOW, MEDIUM, HIGH, CRITICAL;

    public static RiskLevel fromScore(int score) {
        if (score < 0)   score = 0;
        if (score > 100) score = 100;
        if (score <= 24) return LOW;
        if (score <= 49) return MEDIUM;
        if (score <= 74) return HIGH;
        return CRITICAL;
    }
}