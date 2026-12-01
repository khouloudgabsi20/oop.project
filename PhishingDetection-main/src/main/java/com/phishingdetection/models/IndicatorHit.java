
package com.phishingdetection.models;

public class IndicatorHit {

    private String indicatorName;
    private String explanation;
    private int points;

    public IndicatorHit(String indicatorName, String explanation, int points) {
        this.indicatorName = indicatorName;
        this.explanation = explanation;
        this.points = points;
    }

    public String getIndicatorName() {
        return indicatorName;
    }

    public String getExplanation() {
        return explanation;
    }

    public int getPoints() {
        return points;
    }
}
