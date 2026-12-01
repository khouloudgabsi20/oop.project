
package com.phishingdetection.indicators;

import java.util.Locale;

public abstract class KeywordIndicator implements Indicator {

    protected boolean containsKeyword(String text, String... keywords) {

        if (text == null) {
            return false;
        }

        String lowerText = text.toLowerCase(Locale.ROOT);

        for (String keyword : keywords) {

            if (lowerText.contains(keyword.toLowerCase(Locale.ROOT))) {
                return true;
            }
        }

        return false;
    }
}
