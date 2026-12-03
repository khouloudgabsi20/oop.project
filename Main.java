package com.phishingdetection;

import java.util.Arrays;
import java.util.List;
import java.util.Scanner;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import com.phishingdetection.detection.DetectionStrategy;
import com.phishingdetection.detection.RiskAssessment;
import com.phishingdetection.detection.RuleBasedDetector;
import com.phishingdetection.detection.SimulatedMLDetector;
import com.phishingdetection.management.AlertManager;
import com.phishingdetection.management.AlertStatus;
import com.phishingdetection.management.DetectionEngine;
import com.phishingdetection.management.ResultRepository;
import com.phishingdetection.models.DetectionResult;
import com.phishingdetection.models.EmailMessage;
import com.phishingdetection.models.SecurityAlert;

/** Console application: shows a menu and connects the user to the engine. */
public class Main {

    private final List<DetectionStrategy> strategies =
            Arrays.<DetectionStrategy>asList(new RuleBasedDetector(), new SimulatedMLDetector());
    private final ResultRepository repository = new ResultRepository();
    private final AlertManager alertManager = new AlertManager();
    private final DetectionEngine engine =
            new DetectionEngine(strategies.get(0), repository, alertManager);
    private final List<EmailMessage> samples = SampleData.samples();
    private final Scanner scanner = new Scanner(System.in);

    public static void main(String[] args) {
        new Main().run();
    }

    private void run() {
        System.out.println("=== Intelligent Phishing Detection Simulator ===");
        System.out.println("Offline demo: no email is sent and no link is opened.");

        boolean running = true;
        while (running) {
            printMenu();
            String choice = readLine("Choose an option: ");
            if (choice == null) {
                break;   
                
            }
            switch (choice.trim()) {
                case "1": listSamples();        break;
                case "2": analyzeOneSample();   break;
                case "3": analyzeAllSamples();  break;
                case "4": compareDetectors();   break;
                case "5": analyzeOwnEmail();    break;
                case "6": switchDetector();     break;
                case "7": showHistory();        break;
                case "8": showAlerts();         break;
                case "9": updateAlert();        break;
                case "0": running = false;      break;
                default:  System.out.println("Invalid option, please try again.");
            }
        }
        System.out.println("Goodbye!");
    }

    private void printMenu() {
        System.out.println();
        System.out.println("Current detector: " + engine.getStrategy().getName());
        System.out.println("1. List sample emails");
        System.out.println("2. Analyze one sample email");
        System.out.println("3. Analyze all sample emails");
        System.out.println("4. Compare both detectors on one sample (nothing is saved)");
        System.out.println("5. Analyze my own email");
        System.out.println("6. Switch detector");
        System.out.println("7. Show saved results");
        System.out.println("8. Show security alerts");
        System.out.println("9. Review or dismiss an alert");
        System.out.println("0. Exit");
    }

    // ------------------------------------------------------------ actions

    private void listSamples() {
        System.out.println();
        for (int i = 0; i < samples.size(); i++) {
            EmailMessage e = samples.get(i);
            System.out.println((i + 1) + ". " + e.getSender() + " | " + e.getSubject());
        }
    }

    private void analyzeOneSample() {
        EmailMessage email = chooseSample();
        if (email != null) {
            showAndReport(engine.analyze(email));
        }
    }

    private void analyzeAllSamples() {
        for (DetectionResult r : engine.analyzeAll(samples)) {
            showAndReport(r);
        }
    }

    /** Runs every detector through the same DetectionStrategy interface (polymorphism). */
    private void compareDetectors() {
        EmailMessage email = chooseSample();
        if (email == null) {
            return;
        }
        System.out.println();
        System.out.println("Comparing detectors on: " + email.getSubject());
        for (DetectionStrategy strategy : strategies) {
            printAssessment(strategy.assess(email));
        }
    }

    private void analyzeOwnEmail() {
        String sender = readLine("Sender address: ");
        String subject = readLine("Subject: ");
        String body = readLine("Body (one line, links allowed): ");
        if (sender == null || subject == null || body == null) {
            return;
        }
        EmailMessage email = new EmailMessage(sender.trim(), subject, body);
        Matcher m = Pattern.compile("https?://[^\\s<>\"']+").matcher(body);
        while (m.find()) {
            email.addUrl(m.group());
        }
        showAndReport(engine.analyze(email));
    }

    private void switchDetector() {
        System.out.println();
        for (int i = 0; i < strategies.size(); i++) {
            System.out.println((i + 1) + ". " + strategies.get(i).getName());
        }
        int index = readNumber("Choose detector: ") - 1;
        if (index >= 0 && index < strategies.size()) {
            engine.setStrategy(strategies.get(index));
            System.out.println("Now using " + engine.getStrategy().getName());
        } else {
            System.out.println("Invalid choice.");
        }
    }

    private void showHistory() {
        System.out.println();
        if (repository.size() == 0) {
            System.out.println("No results saved yet. Analyze an email first.");
            return;
        }
        int number = 1;
        for (DetectionResult r : repository.getAll()) {
            RiskAssessment a = r.getAssessment();
            System.out.println(number + ". " + a.getLevel() + " (" + a.getScore() + ") - "
                    + r.getEmail().getSubject() + " [" + a.getStrategyName() + "]");
            number++;
        }
    }

    private void showAlerts() {
        System.out.println();
        if (alertManager.getAllAlerts().isEmpty()) {
            System.out.println("No security alerts. Alerts are created for MEDIUM, HIGH and CRITICAL results.");
            return;
        }
        for (SecurityAlert alert : alertManager.getAllAlerts()) {
            RiskAssessment a = alert.getResult().getAssessment();
            System.out.println("Alert #" + alert.getId() + " [" + alert.getStatus() + "] "
                    + a.getLevel() + " (" + a.getScore() + ") - "
                    + alert.getResult().getEmail().getSubject());
        }
        System.out.println("New alerts waiting: " + alertManager.getAlertsByStatus(AlertStatus.NEW).size());
    }

    private void updateAlert() {
        showAlerts();
        if (alertManager.getAllAlerts().isEmpty()) {
            return;
        }
        int id = readNumber("Alert number: ");
        String action = readLine("Type R to mark as reviewed or D to dismiss: ");
        if (action == null) {
            return;
        }
        boolean updated;
        if (action.trim().equalsIgnoreCase("R")) {
            updated = alertManager.markReviewed(id);
        } else if (action.trim().equalsIgnoreCase("D")) {
            updated = alertManager.dismiss(id);
        } else {
            System.out.println("Unknown action. Nothing changed.");
            return;
        }
        if (updated) {
            System.out.println("Alert #" + id + " updated.");
        } else {
            System.out.println("There is no alert with number " + id + ".");
        }
    }

    // ------------------------------------------------------------ helpers

    private void showAndReport(DetectionResult result) {
        System.out.println();
        System.out.println("From:    " + result.getEmail().getSender());
        System.out.println("Subject: " + result.getEmail().getSubject());
        printAssessment(result.getAssessment());
        printAlertNotice(result);
    }

    /** Tells the user if this result caused a security alert to be created. */
    private void printAlertNotice(DetectionResult result) {
        for (SecurityAlert alert : alertManager.getAllAlerts()) {
            if (alert.getResult() == result) {
                System.out.println(">>> SECURITY ALERT #" + alert.getId()
                        + " created (" + alert.getStatus() + "). Use option 8 to view it.");
            }
        }
    }
    private void printAssessment(RiskAssessment a) {
        System.out.println("----------------------------------------------");
        System.out.println("Detector: " + a.getStrategyName());
        System.out.println("Risk:     " + a.getLevel() + " (score " + a.getScore() + "/100)");
        System.out.println("Reasons:");
        for (String reason : a.getExplanations()) {
            System.out.println("  - " + reason);
        }
        System.out.println("(An automated estimate, not a guarantee that the email is safe or malicious.)");
    }

    private EmailMessage chooseSample() {
        listSamples();
        int index = readNumber("Sample number: ") - 1;
        if (index < 0 || index >= samples.size()) {
            System.out.println("Invalid sample number.");
            return null;
        }
        return samples.get(index);
    }

    private String readLine(String prompt) {
        System.out.print(prompt);
        return scanner.hasNextLine() ? scanner.nextLine() : null;
    }

    /** Reads a whole number; returns -1 if the user typed something else. */
    private int readNumber(String prompt) {
        String text = readLine(prompt);
        if (text == null) {
            return -1;
        }
        try {
            return Integer.parseInt(text.trim());
        } catch (NumberFormatException e) {
            return -1;
        }
    }
}