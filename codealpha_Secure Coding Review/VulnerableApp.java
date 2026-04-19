// VulnerableApp.java
// CodeAlpha Cybersecurity Internship - Task 3
// This file shows common security mistakes in Java code
// Made by vaanya

import java.sql.*;
import java.io.*;
import java.security.MessageDigest;
import java.util.logging.Logger;

public class VulnerableApp {

    // ----------------------------------------
    // Problem 1 - Hardcoded Credentials
    // storing passwords directly in code is bad
    // anyone who reads this file can see them
    // ----------------------------------------
    static String dbUrl = "jdbc:mysql://localhost:3306/mydb";
    static String dbUser = "root";
    static String dbPassword = "admin123";  // bad! should not hardcode this


    // ----------------------------------------
    // Problem 2 - SQL Injection
    // user input is directly put into the query
    // attacker can type: ' OR '1'='1 to bypass login
    // ----------------------------------------
    static void loginUser(String username, String password) {
        try {
            Connection conn = DriverManager.getConnection(dbUrl, dbUser, dbPassword);

            // this is dangerous - user input goes directly into query
            String query = "SELECT * FROM users WHERE username='" + username + "' AND password='" + password + "'";

            Statement stmt = conn.createStatement();
            ResultSet rs = stmt.executeQuery(query);

            if (rs.next()) {
                System.out.println("Login successful!");
            } else {
                System.out.println("Login failed.");
            }

        } catch (SQLException e) {
            e.printStackTrace();  // also bad - shows internal errors to user
        }
    }


    // ----------------------------------------
    // Problem 3 - Weak Password Hashing (MD5)
    // MD5 is broken and can be cracked easily
    // ----------------------------------------
    static String hashPassword(String password) {
        try {
            MessageDigest md = MessageDigest.getInstance("MD5");  // should not use MD5
            byte[] hash = md.digest(password.getBytes());

            StringBuilder result = new StringBuilder();
            for (byte b : hash) {
                result.append(String.format("%02x", b));
            }
            return result.toString();

        } catch (Exception e) {
            return null;
        }
    }


    // ----------------------------------------
    // Problem 4 - Path Traversal
    // if user sends "../../etc/passwd" as filename
    // the app will read system files it shouldn't
    // ----------------------------------------
    static String readFile(String filename) {
        try {
            // no check on what filename contains
            FileReader fr = new FileReader("/uploads/" + filename);
            BufferedReader br = new BufferedReader(fr);

            String line;
            StringBuilder content = new StringBuilder();
            while ((line = br.readLine()) != null) {
                content.append(line).append("\n");
            }
            br.close();
            return content.toString();

        } catch (IOException e) {
            e.printStackTrace();
            return null;
        }
    }


    // ----------------------------------------
    // Problem 5 - Logging Sensitive Data
    // card number and cvv are being logged
    // log files can be seen by many people
    // ----------------------------------------
    static Logger logger = Logger.getLogger("VulnerableApp");

    static void processPayment(String cardNumber, String cvv, double amount) {
        // logging full card details is a big security issue
        logger.info("Payment: card=" + cardNumber + " cvv=" + cvv + " amount=" + amount);

        System.out.println("Payment done for amount: " + amount);
    }


    // ----------------------------------------
    // Problem 6 - No Input Validation
    // no checks on what the user is sending
    // can cause XSS, crashes, or injection
    // ----------------------------------------
    static void registerUser(String username, String email, int age) {
        // age can be -1 or 9999, email can be anything, username can have html tags
        System.out.println("Registered: " + username + " | " + email + " | age: " + age);

        // this is dangerous in a web app - user can inject HTML
        System.out.println("<h1>Welcome " + username + "!</h1>");
    }


    public static void main(String[] args) {
        System.out.println("=== VulnerableApp.java ===");
        System.out.println("This file has intentional security problems for review.");
        System.out.println("See SecureApp.java for the fixed version.\n");

        // showing the problems
        loginUser("admin", "password");
        System.out.println("MD5 hash: " + hashPassword("mypassword"));
        processPayment("4111111111111111", "123", 500.0);
        registerUser("", "not-an-email", -1);
    }
}