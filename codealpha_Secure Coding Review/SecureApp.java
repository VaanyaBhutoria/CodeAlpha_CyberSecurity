// SecureApp.java
// CodeAlpha Cybersecurity Internship - Task 3
// This is the fixed version of VulnerableApp.java
// All security issues have been corrected
// Made by vaanya

import java.sql.*;
import java.io.*;
import java.nio.file.*;
import java.util.regex.*;
import java.util.logging.Logger;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import java.security.SecureRandom;
import java.util.Base64;

public class SecureApp {

    // ----------------------------------------
    // Fix 1 - No Hardcoded Credentials
    // reading from environment variables instead
    // so credentials are not stored in code
    // ----------------------------------------
    static String dbUrl = System.getenv("DB_URL");
    static String dbUser = System.getenv("DB_USER");
    static String dbPassword = System.getenv("DB_PASSWORD");  // safe!


    // ----------------------------------------
    // Fix 2 - Prevent SQL Injection
    // using PreparedStatement with ? placeholders
    // user input is never directly in the query
    // ----------------------------------------
    static boolean loginUser(String username, String password) {

        // basic check first
        if (username == null || username.isEmpty() || password == null || password.isEmpty()) {
            System.out.println("username or password is empty");
            return false;
        }

        try {
            Connection conn = DriverManager.getConnection(dbUrl, dbUser, dbPassword);

            // safe - using ? so user input cant break the query
            String query = "SELECT id, password_hash FROM users WHERE username = ?";
            PreparedStatement ps = conn.prepareStatement(query);
            ps.setString(1, username);  // input is safely bound here

            ResultSet rs = ps.executeQuery();

            if (rs.next()) {
                String storedHash = rs.getString("password_hash");
                return checkPassword(password, storedHash);
            }
            return false;

        } catch (SQLException e) {
            // only log internally, don't show to user
            System.err.println("database error during login");
            return false;
        }
    }


    // ----------------------------------------
    // Fix 3 - Strong Password Hashing (PBKDF2)
    // much stronger than MD5
    // uses salt so same password gives different hash
    // ----------------------------------------
    static String hashPassword(String password) {
        try {
            // generate random salt
            byte[] salt = new byte[16];
            new SecureRandom().nextBytes(salt);

            // PBKDF2 is designed for password hashing
            PBEKeySpec spec = new PBEKeySpec(password.toCharArray(), salt, 310000, 256);
            SecretKeyFactory skf = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
            byte[] hash = skf.generateSecret(spec).getEncoded();

            // store salt + hash together
            return Base64.getEncoder().encodeToString(salt) + ":" + Base64.getEncoder().encodeToString(hash);

        } catch (Exception e) {
            System.err.println("error hashing password");
            return null;
        }
    }

    // check if password matches the stored hash
    static boolean checkPassword(String inputPassword, String storedHash) {
        try {
            String[] parts = storedHash.split(":");
            byte[] salt = Base64.getDecoder().decode(parts[0]);
            byte[] expected = Base64.getDecoder().decode(parts[1]);

            PBEKeySpec spec = new PBEKeySpec(inputPassword.toCharArray(), salt, 310000, 256);
            SecretKeyFactory skf = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
            byte[] actual = skf.generateSecret(spec).getEncoded();

            // compare both hashes
            if (expected.length != actual.length) return false;
            int diff = 0;
            for (int i = 0; i < expected.length; i++) {
                diff |= expected[i] ^ actual[i];
            }
            return diff == 0;

        } catch (Exception e) {
            return false;
        }
    }


    // ----------------------------------------
    // Fix 4 - Prevent Path Traversal
    // checking that the file is inside the allowed folder
    // blocking any "../" in the filename
    // ----------------------------------------
    static String readFile(String filename) {

        // reject if null or has path tricks
        if (filename == null || filename.contains("..") || filename.contains("/") || filename.contains("\\")) {
            System.out.println("invalid filename blocked");
            return null;
        }

        // only allow letters, numbers, dash, dot, underscore
        if (!filename.matches("^[a-zA-Z0-9._-]+$")) {
            System.out.println("filename has invalid characters");
            return null;
        }

        try {
            Path base = Paths.get("/uploads").toAbsolutePath().normalize();
            Path file = base.resolve(filename).normalize();

            // make sure it's still inside /uploads
            if (!file.startsWith(base)) {
                System.out.println("path traversal attempt blocked!");
                return null;
            }

            return Files.readString(file);

        } catch (IOException e) {
            System.err.println("could not read file");
            return null;
        }
    }


    // ----------------------------------------
    // Fix 5 - Don't Log Sensitive Data
    // only log last 4 digits of card
    // never log CVV
    // ----------------------------------------
    static Logger logger = Logger.getLogger("SecureApp");

    static void processPayment(String cardNumber, String cvv, double amount) {

        // mask card number - only show last 4
        String masked = "**** **** **** " + cardNumber.substring(cardNumber.length() - 4);

        // cvv is never logged at all
        logger.info("Payment processed: card=" + masked + " amount=" + amount);

        System.out.println("Payment done for: " + amount);
    }


    // ----------------------------------------
    // Fix 6 - Input Validation
    // checking all inputs before using them
    // ----------------------------------------
    static void registerUser(String username, String email, int age) {

        // check username - only letters/numbers/underscore, 3 to 20 chars
        if (username == null || !username.matches("^[a-zA-Z0-9_]{3,20}$")) {
            System.out.println("Error: invalid username");
            return;
        }

        // basic email check
        if (email == null || !email.matches("^[a-zA-Z0-9._%+\\-]+@[a-zA-Z0-9.\\-]+\\.[a-zA-Z]{2,}$")) {
            System.out.println("Error: invalid email");
            return;
        }

        // age should be reasonable
        if (age < 16 || age > 100) {
            System.out.println("Error: invalid age");
            return;
        }

        // escape html characters to prevent XSS
        String safeUsername = username
            .replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;");

        System.out.println("Registered: " + safeUsername + " | " + email + " | age: " + age);
        System.out.println("<h1>Welcome " + safeUsername + "!</h1>");  // now safe to render
    }


    public static void main(String[] args) {
        System.out.println("=== SecureApp.java - Fixed Version ===");
        System.out.println("All security issues from VulnerableApp.java are fixed here.\n");

        // test valid input
        registerUser("vaanya123", "vaanya@college.edu", 20);

        // test invalid input - should be rejected
        System.out.println("\nTesting invalid inputs:");
        registerUser("", "not-an-email", -1);  // should print errors

        // test password hashing
        String hash = hashPassword("mypassword");
        System.out.println("\nPassword hash: " + hash);
        System.out.println("Password check: " + checkPassword("mypassword", hash));
        System.out.println("Wrong password check: " + checkPassword("wrongpassword", hash));
    }
}