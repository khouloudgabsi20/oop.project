package com.phishingdetection.detection;

import java.util.ArrayList;
import java.util.List;

import com.phishingdetection.indicators.CredentialRequestIndicator;
import com.phishingdetection.indicators.Indicator;
import com.phishingdetection.indicators.SenderMismatchIndicator;
import com.phishingdetection.indicators.SuspiciousUrlIndicator;
import com.phishingdetection.indicators.UrgencyWordsIndicator;
import com.phishingdetection.models.EmailMessage;
import com.phishingdetection.models.IndicatorHit;

public class RuleBasedDetector implements DetectionStrategy {

    private final List<Indicator> indicators;

    public RuleBasedDetector() {
        this.indicators = new ArrayList<>();
        this.indicators.add(new UrgencyWordsIndicator());
        this.indicators.add(new CredentialRequestIndicator());
        this.indicators.add(new SuspiciousUrlIndicator());
        this.indicators.add(new SenderMismatchIndicator());
    }

    public RuleBasedDetector(List<Indicator> indicators) {
        this.indicators = indicators;
    }

    @Override
    public String getName() { return "RuleBasedDetector"; }

    @Override
    public RiskAssessment assess(EmailMessage email) {
        if (email == null) throw new IllegalArgumentException("email must not be null");

        int total = 0;
        List<String> explanations = new ArrayList<>();
        IndicatorHit strongest = null;

        for (Indicator ind : indicators) {
            IndicatorHit hit = ind.analyze(email);
            if (hit == null) continue;

            total += Math.max(0, hit.getPoints());
            explanations.add(hit.getIndicatorName() + " (+" + hit.getPoints() + "): "
                             + hit.getExplanation());

            if (strongest == null || hit.getPoints() > strongest.getPoints()) {
                strongest = hit;
            }
        }

        if (strongest != null) {
            explanations.add(0, "Strongest signal: " + strongest.getIndicatorName());
        } else {
            explanations.add("No indicators fired.");
        }

        return new RiskAssessment(total, explanations, getName());
    }
}