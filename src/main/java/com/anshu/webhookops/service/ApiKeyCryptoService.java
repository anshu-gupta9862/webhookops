package com.anshu.webhookops.service;

import org.springframework.stereotype.Service;

import java.security.SecureRandom;
import java.util.HexFormat;

@Service
public class ApiKeyCryptoService {

    private final SecureRandom secureRandom = new SecureRandom();

    public String generateApiKey() {
        byte[] prefixBytes = new byte[4];
        byte[] secretBytes = new byte[32];

        secureRandom.nextBytes(prefixBytes);
        secureRandom.nextBytes(secretBytes);

        String prefix = HexFormat.of().formatHex(prefixBytes);
        String secret = HexFormat.of().formatHex(secretBytes);

        return "whk_" + prefix + "_" + secret;
    }

    public String hashApiKey(String apiKey) {
        try {
            var digest = java.security.MessageDigest.getInstance("SHA-256");
            byte[] hashBytes = digest.digest(
                    apiKey.getBytes(java.nio.charset.StandardCharsets.UTF_8)
            );

            return HexFormat.of().formatHex(hashBytes);

        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 algorithm is unavailable", e);
        }
    }

    public boolean verifyApiKey(String submittedKey, String storedHash) {
        String submittedHash = hashApiKey(submittedKey);

        return java.security.MessageDigest.isEqual(
                submittedHash.getBytes(java.nio.charset.StandardCharsets.UTF_8),
                storedHash.getBytes(java.nio.charset.StandardCharsets.UTF_8)
        );
    }

    public String extractKeyPrefix(String apiKey) {
        String[] parts = apiKey.split("_", 3);

        if (parts.length != 3 || !parts[0].equals("whk")) {
            throw new IllegalArgumentException("Invalid API key format");
        }

        return parts[1];
    }
}