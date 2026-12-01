package com.phishingdetection.detection;

import java.util.ArrayList;
import java.util.List;

import com.phishingdetection.models.EmailMessage;

public class SimulatedMLDetector implements DetectionStrategy {

    private static final double[] WEIGHTS = { 1.5, 1.8, -0.5, 1.2, 0.9 };
    private static final double BIAS = -1.2;

    @Override
    public String getName() { return "SimulatedMLDetector"; }

    private double[] extractFeatures(EmailMessage email) {
        String body    = safe(email.getBody());
        String subject = safe(email.getSubject());
        int urlCount   = email.getUrls() == null ? 0 : email.getUrls().size();

        double hasUrgencyWord   = body.toLowerCase().matches(".*(urgent|immediately|suspend|verify|expire).*") ? 1 : 0;
        double hasPasswordWord  = body.toLowerCase().matches(".*(password|login|credential|sign in).*") ? 1 : 0;
        double bodyLengthScore  = Math.min(1.0, body.length() / 1000.0);
        double urlDensity       = Math.min(1.0, urlCount / 5.0);
        double subjectCapsRatio = capsRatio(subject);

        return new double[] { hasUrgencyWord, hasPasswordWord, bodyLengthScore, urlDensity, subjectCapsRatio };
    }

    @Override
    public RiskAssessment assess(EmailMessage email) {
        if (email == null) throw new IllegalArgumentException("email must not be null");

        double[] f = extractFeatures(email);
        double z = BIAS;
        for (int i = 0; i < f.length; i++) z += WEIGHTS[i] * f[i];

        double prob = 1.0 / (1.0 + Math.exp(-z));
        int score = (int) Math.round(prob * 100);

        List<String> explanations = new ArrayList<>();
        explanations.add(String.format("Simulated probability of phishing: %.2f", prob));
        explanations.add("NOTE: simulated classifier — not trained on real data; result is an estimate, not proof.");

        return new RiskAssessment(score, explanations, getName());
    }

    private static String safe(String s) { return s == null ? "" : s; }
    private static double capsRatio(String s) {
        if (s.isEmpty()) return 0;
        long caps = s.chars().filter(Character::isUpperCase).count();
        return (double) caps / s.length();
    }
}