
package com.phishingdetection.models;

import java.util.ArrayList;
import java.util.List;

public class EmailMessage {

    private String sender;
    private String subject;
    private String body;
    private List<String> urls; // Added this

    public EmailMessage(String sender, String subject, String body) {
        this.sender = sender;
        this.subject = subject;
        this.body = body;
        this.urls = new ArrayList<>(); // Initialize empty list
    }

    public String getSender() {
        return sender;
    }

    public String getSubject() {
        return subject;
    }

    public String getBody() {
        return body;
    }

    // Added this getter
    public List<String> getUrls() {
        return urls;
    }

    // Added this setter so you can add URLs to the email later
    public void addUrl(String url) {
        this.urls.add(url);
    }
}