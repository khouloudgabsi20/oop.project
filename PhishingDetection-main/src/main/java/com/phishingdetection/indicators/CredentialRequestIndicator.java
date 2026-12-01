
package com.phishingdetection.indicators;

import com.phishingdetection.models.EmailMessage;
import com.phishingdetection.models.IndicatorHit;

public class CredentialRequestIndicator extends KeywordIndicator {

    @Override
    public IndicatorHit analyze(EmailMessage email) {

        String text = email.getSubject() + " " + email.getBody();

        String[] sensitiveWords = {
            "password",
            "login credentials",
            "credit card",
            "bank account",
            "verify your account",
            "enter your pin",
            "security code"
        };

        if (containsKeyword(text, sensitiveWords)) {

            return new IndicatorHit(
                "Credential Request",
                "The email requests sensitive personal or financial information.",
                30
            );
        }

        return null;
    }
}
