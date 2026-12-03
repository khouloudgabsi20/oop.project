package com.phishingdetection.detection;

import java.util.ArrayList;
import java.util.List;

import com.phishingdetection.models.EmailMessage;

public class SimulatedMLDetector implements DetectionStrategy {

    private static final double[] WEIGHTS = { 1.5, 1.8, -0.5, 1.2, 0.9 };
    private static final double BIAS = -1.2;

    // Human-readable name of each feature, in the same order as WEIGHTS
    private static final String[] FEATURE_NAMES = {
        "Urgency wording in the body",
        "Request for password or login",
        "Length of the body text",
        "Number of links",
        "Capital letters in the subject"
    };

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

        // Explain how much each feature pushed the result up or down
        List<String> explanations = new ArrayList<>();
        int strongest = -1;
        double strongestValue = 0;

        for (int i = 0; i < f.length; i++) {
            double contribution = WEIGHTS[i] * f[i];
            if (contribution == 0) continue;   // this feature did not appear in the email

            String direction = contribution > 0 ? "raises" : "lowers";
            explanations.add(String.format("%s %s the risk (weight %+.2f)",
                                           FEATURE_NAMES[i], direction, contribution));

            if (contribution > strongestValue) {
                strongestValue = contribution;
                strongest = i;
            }
        }

        if (strongest >= 0) {
            explanations.add(0, "Strongest signal: " + FEATURE_NAMES[strongest]);
        } else {
            explanations.add(0, "No suspicious features found.");
        }

        explanations.add(String.format("Simulated probability of phishing: %.2f", prob));
        explanations.add("NOTE: simulated classifier - not trained on real data; result is an estimate, not proof.");

        return new RiskAssessment(score, explanations, getName());
    }

    private static String safe(String s) { return s == null ? "" : s; }
    private static double capsRatio(String s) {
        if (s.isEmpty()) return 0;
        long caps = s.chars().filter(Character::isUpperCase).count();
        return (double) caps / s.length();
    }
}