package com.phishingdetection.detection;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

public class RiskAssessment {
    private final int score;
    private final RiskLevel level;
    private final List<String> explanations;
    private final String strategyName;

    public RiskAssessment(int score, List<String> explanations, String strategyName) {
        this.score = Math.max(0, Math.min(100, score));
        this.level = RiskLevel.fromScore(this.score);
        this.explanations = Collections.unmodifiableList(new ArrayList<>(explanations));
        this.strategyName = strategyName;
    }

    public int getScore()                 { return score; }
    public RiskLevel getLevel()           { return level; }
    public List<String> getExplanations() { return explanations; }
    public String getStrategyName()       { return strategyName; }
}