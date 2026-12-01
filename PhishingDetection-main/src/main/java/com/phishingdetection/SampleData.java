package com.phishingdetection;

import java.util.ArrayList;
import java.util.List;

import com.phishingdetection.models.EmailMessage;

/** Fake, offline sample emails for the demonstration. No link is ever opened. */
public final class SampleData {

    private SampleData() { }

    public static List<EmailMessage> samples() {
        List<EmailMessage> list = new ArrayList<>();

        // 1) normal email -> expected LOW
        EmailMessage safe = new EmailMessage(
                "sara.ben@university.edu",
                "Meeting notes from Tuesday",
                "Hi team, here are the notes from our project meeting. "
                + "The slides are on the course page: https://www.university.edu/course/notes");
        safe.addUrl("https://www.university.edu/course/notes");
        list.add(safe);

        // 2) promotion with an insecure link -> expected MEDIUM
        EmailMessage promo = new EmailMessage(
                "newsletter@shop-deals.com",
                "Limited time offer on all items",
                "Do not miss our sale. Browse the catalogue here: http://shop-deals.com/sale");
        promo.addUrl("http://shop-deals.com/sale");
        list.add(promo);

        // 3) fake brand sender asking to verify the account -> expected HIGH
        EmailMessage fakeBrand = new EmailMessage(
                "security@microsoft-support.net",
                "Action required on your mailbox",
                "We noticed a problem. Please verify your account immediately at "
                + "https://microsoft-support.net/login to avoid interruption.");
        fakeBrand.addUrl("https://microsoft-support.net/login");
        list.add(fakeBrand);

        // 4) the example scenario from the assignment -> expected CRITICAL
        EmailMessage critical = new EmailMessage(
                "support@paypal-secure.com",
                "URGENT: Account suspended - act now",
                "Your account will be suspended unless you act immediately. "
                + "Enter your password and credit card details at "
                + "http://192.168.10.5/paypal/login");
        critical.addUrl("http://192.168.10.5/paypal/login");
        list.add(critical);

        return list;
    }
}