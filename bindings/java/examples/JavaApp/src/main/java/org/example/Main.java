package org.example;

import org.openhttpa.ConfidentialClient;

public class Main {
    public static void main(String[] args) {
        String endpoint = System.getenv().getOrDefault("OPENHTTPA_SERVER", "http://127.0.0.1:8080");

        // Verifies the server's attestation first, then sends the prompt encrypted.
        // Throws a RuntimeException if either fails.
        String reply = ConfidentialClient.chat(endpoint, "llama3", "What does attestation prove?");
        System.out.println(reply);
    }
}
