package com.phishingdetection.models;

import java.time.LocalDateTime;

import com.phishingdetection.detection.RiskAssessment;

/** The outcome of  one email: the email, the assessment and the time. */
public class DetectionResult {

    private final EmailMessage email;
    private final RiskAssessment assessment;
    private final LocalDateTime analyzedAt;

    public DetectionResult(EmailMessage email, RiskAssessment assessment) {
        if (email == null || assessment == null) {
            throw new IllegalArgumentException("email and assessment must not be null");
        }
        this.email = email;
        this.assessment = assessment;
        this.analyzedAt = LocalDateTime.now();
    }

    public EmailMessage getEmail()        { return email; }
    public RiskAssessment getAssessment() { return assessment; }
    public LocalDateTime getAnalyzedAt()  { return analyzedAt; }
}