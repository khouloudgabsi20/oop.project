
package com.phishingdetection.indicators;

import com.phishingdetection.models.EmailMessage;
import com.phishingdetection.models.IndicatorHit;

public class SenderMismatchIndicator implements Indicator {

    @Override
    public IndicatorHit analyze(EmailMessage email) {

        String sender = email.getSender().toLowerCase();

        String[] trustedBrands = {
            "paypal",
            "microsoft",
            "amazon",
            "google",
            "apple"
        };

        for (String brand : trustedBrands) {

            if (sender.contains(brand)) {

                String[] parts = sender.split("@");

                if (parts.length != 2) {
                    return new IndicatorHit(
                        "Sender Mismatch",
                        "The sender email address has an invalid format.",
                        20
                    );
                }

                String domain = parts[1];

                if (!domain.equals(brand + ".com")) {

                    return new IndicatorHit(
                        "Sender Mismatch",
                        "The sender uses a domain that resembles a trusted brand but is not its expected domain.",
                        25
                    );
                }
            }
        }

        return null;
    }
}
