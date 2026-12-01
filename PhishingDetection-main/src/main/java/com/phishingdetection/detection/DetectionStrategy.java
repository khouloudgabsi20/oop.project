package com.phishingdetection.detection;

import com.phishingdetection.models.EmailMessage;

public interface DetectionStrategy {
    String getName();
    RiskAssessment assess(EmailMessage email);
}
