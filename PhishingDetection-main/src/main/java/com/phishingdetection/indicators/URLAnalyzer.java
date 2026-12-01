
package com.phishingdetection.indicators;

import java.net.URI;
import java.net.URISyntaxException;
import java.util.ArrayList;
import java.util.List;

public class URLAnalyzer {

    public List<String> analyze(String url) {

        List<String> findings = new ArrayList<>();

        if (url == null || url.trim().isEmpty()) {
            return findings;
        }

        String cleanUrl = url.trim();

        // Check for the @ symbol
        if (cleanUrl.contains("@")) {
            findings.add("URL contains an @ symbol");
        }

        try {
            URI uri = new URI(cleanUrl);

            String scheme = uri.getScheme();
            String host = uri.getHost();

            // Check if the URL uses HTTP
            if ("http".equalsIgnoreCase(scheme)) {
                findings.add("URL uses HTTP instead of HTTPS");
            }

            if (host == null) {
                findings.add("URL has an invalid host");
                return findings;
            }

            // Check if the URL uses an IP address
            if (host.matches("\\d{1,3}(\\.\\d{1,3}){3}")) {
                findings.add("URL uses an IP address");
            }

            // Check for too many subdomains
            String[] parts = host.split("\\.");

            if (parts.length > 3) {
                findings.add("URL contains many subdomains");
            }

        } catch (URISyntaxException e) {
            findings.add("URL has an invalid format");
        }

        return findings;
    }
}
