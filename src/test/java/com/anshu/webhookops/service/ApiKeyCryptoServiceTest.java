package com.anshu.webhookops.service;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class ApiKeyCryptoServiceTest {

    private final ApiKeyCryptoService cryptoService =
            new ApiKeyCryptoService();

    @Test
    void shouldGenerateUniqueApiKeys() {
        String key1 = cryptoService.generateApiKey();
        String key2 = cryptoService.generateApiKey();

        assertNotEquals(key1, key2);
        assertTrue(key1.startsWith("whk_"));
    }

    @Test
    void shouldExtractKeyPrefix() {
        String apiKey = cryptoService.generateApiKey();

        String prefix = cryptoService.extractKeyPrefix(apiKey);

        assertEquals(8, prefix.length());
    }

    @Test
    void shouldGenerateSha256Hash() {
        String apiKey = cryptoService.generateApiKey();

        String hash = cryptoService.hashApiKey(apiKey);

        assertEquals(64, hash.length());
    }

    @Test
    void shouldVerifyCorrectApiKey() {
        String apiKey = cryptoService.generateApiKey();
        String hash = cryptoService.hashApiKey(apiKey);

        assertTrue(cryptoService.verifyApiKey(apiKey, hash));
    }

    @Test
    void shouldRejectIncorrectApiKey() {
        String originalKey = cryptoService.generateApiKey();
        String storedHash = cryptoService.hashApiKey(originalKey);

        String incorrectKey = cryptoService.generateApiKey();

        assertFalse(cryptoService.verifyApiKey(incorrectKey, storedHash));
    }
}