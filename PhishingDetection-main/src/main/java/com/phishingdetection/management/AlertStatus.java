package com.phishingdetection.management;

/** The possible states of a security alert. */
public enum AlertStatus {
    NEW,        // just created, nobody looked at it yet
    REVIEWED,   // the user checked it
    DISMISSED   // the user decided to ignore it
}



