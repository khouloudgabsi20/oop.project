
package com.phishingdetection.indicators;

import com.phishingdetection.models.EmailMessage;
import com.phishingdetection.models.IndicatorHit;

public interface Indicator {

    IndicatorHit analyze(EmailMessage email);

}
