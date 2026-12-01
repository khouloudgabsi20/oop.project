
package com.phishingdetection.indicators;

import com.phishingdetection.models.EmailMessage;
import com.phishingdetection.models.IndicatorHit;

public class UrgencyWordsIndicator extends KeywordIndicator {

    @Override
    public IndicatorHit analyze(EmailMessage email) {

        String text = email.getSubject() + " " + email.getBody();

        String[] urgencyWords = {
            "urgent",
            "immediately",
            "act now",
            "account suspended",
            "limited time",
            "verify now"
        };

        if (containsKeyword(text, urgencyWords)) {

            return new IndicatorHit(
                "Urgency Words",
                "The email uses urgent or threatening language to pressure the recipient.",
                15
            );
        }

        return null;
    }
}
