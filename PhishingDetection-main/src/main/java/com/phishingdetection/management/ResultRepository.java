package com.phishingdetection.management;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

import com.phishingdetection.detection.RiskLevel;
import com.phishingdetection.models.DetectionResult;

/** Stores every detection result in memory so it can be reviewed later. */
public class ResultRepository {

    private final List<DetectionResult> results = new ArrayList<>();

    public void save(DetectionResult result) {
        if (result == null) {
            throw new IllegalArgumentException("result must not be null");
        }
        results.add(result);
    }

    /** Returns all stored results (read-only view). */
    public List<DetectionResult> getAll() {
        return Collections.unmodifiableList(results);
    }

    /** Returns only the results that have the given risk level. */
    public List<DetectionResult> getByLevel(RiskLevel level) {
        List<DetectionResult> found = new ArrayList<>();
        for (DetectionResult r : results) {
            if (r.getAssessment().getLevel() == level) {
                found.add(r);
            }
        }
        return found;
    }

    public int size() {
        return results.size();
    }
}