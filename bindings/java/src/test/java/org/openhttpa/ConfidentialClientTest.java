package org.openhttpa;

import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;

public class ConfidentialClientTest {
    private static void assertFails(String endpoint, String prompt, String reason) {
        RuntimeException e = assertThrows(
                RuntimeException.class, () -> ConfidentialClient.chat(endpoint, "llama3", prompt));
        assertTrue(e.getMessage().contains(reason), e.getMessage());
    }

    @Test
    public void nullArgumentsAreAnErrorNotACrash() {
        assertFails(null, "hello", "Invalid endpoint string");
        assertFails("http://127.0.0.1:1", null, "Invalid prompt string");
    }

    @Test
    public void anInvalidOrUnreachableServerIsAnError() {
        assertFails("not a uri", "hello", "Invalid endpoint URI");
        assertFails("http://127.0.0.1:1", "hello", "");
    }

    @Test
    @EnabledIfEnvironmentVariable(named = "OPENHTTPA_SERVER", matches = ".+")
    public void aServerAnswers() {
        String reply = ConfidentialClient.chat(System.getenv("OPENHTTPA_SERVER"), "llama3", "Hello");
        assertTrue(reply.contains("Hello"), reply);
    }
}
