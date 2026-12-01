
package com.phishingdetection.indicators;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import com.phishingdetection.models.EmailMessage;
import com.phishingdetection.models.IndicatorHit;

public class SuspiciousUrlIndicator implements Indicator {

    private URLAnalyzer urlAnalyzer = new URLAnalyzer();

    @Override
    public IndicatorHit analyze(EmailMessage email) {

        String body = email.getBody();

        if (body == null || body.isEmpty()) {
            return null;
        }

        Pattern pattern = Pattern.compile("https?://[^\\s<>\"']+");
        Matcher matcher = pattern.matcher(body);

        StringBuilder explanation = new StringBuilder();

        while (matcher.find()) {

            String url = matcher.group();

            List<String> findings = urlAnalyzer.analyze(url);

            if (!findings.isEmpty()) {

                explanation.append("Suspicious URL: ")
                           .append(url)
                           .append(" - ");

                for (String finding : findings) {
                    explanation.append(finding).append("; ");
                }
            }
        }

        if (explanation.length() > 0) {
            return new IndicatorHit(
                "Suspicious URL",
                explanation.toString(),
                25
            );
        }

        return null;
    }
}
