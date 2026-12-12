package com.anshu.webhookops.service;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class SecretEncryptionServiceTest {

    @Test
    void encryptAndDecryptShouldReturnOriginalSecret() {
        String masterKey =
                "5GO1rakIkNe5P13yURb+JAqtjt0sjxguLsjg9XSYHO4=";

        SecretEncryptionService service =
                new SecretEncryptionService(masterKey);

        String originalSecret = "my-webhook-signing-secret";

        byte[] encrypted = service.encrypt(originalSecret);

        String decrypted = service.decrypt(encrypted);

        assertEquals(originalSecret, decrypted);
    }

    @Test
    void encryptTwiceShouldProduceDifferentCiphertexts() {
        String masterKey =
                "5GO1rakIkNe5P13yURb+JAqtjt0sjxguLsjg9XSYHO4=";

        SecretEncryptionService service =
                new SecretEncryptionService(masterKey);

        String originalSecret = "my-webhook-signing-secret";

        byte[] firstEncrypted = service.encrypt(originalSecret);
        byte[] secondEncrypted = service.encrypt(originalSecret);

        assertFalse(java.util.Arrays.equals(firstEncrypted, secondEncrypted));
        assertEquals(originalSecret, service.decrypt(firstEncrypted));
        assertEquals(originalSecret, service.decrypt(secondEncrypted));
    }

    @Test
    void decryptShouldThrowWhenCiphertextOrTagIsTampered() {
        String masterKey =
                "5GO1rakIkNe5P13yURb+JAqtjt0sjxguLsjg9XSYHO4=";

        SecretEncryptionService service =
                new SecretEncryptionService(masterKey);

        byte[] encrypted = service.encrypt("my-webhook-signing-secret");
        byte[] tampered = encrypted.clone();
        tampered[tampered.length - 1] ^= 0x01;

        assertThrows(
                IllegalArgumentException.class,
                () -> service.decrypt(tampered)
        );
    }

    @Test
    void decryptShouldThrowWhenPayloadIsTruncatedOrNull() {
        String masterKey =
                "5GO1rakIkNe5P13yURb+JAqtjt0sjxguLsjg9XSYHO4=";

        SecretEncryptionService service =
                new SecretEncryptionService(masterKey);

        byte[] shortArray = new byte[27];

        assertThrows(IllegalArgumentException.class, () -> service.decrypt(null));
        assertThrows(IllegalArgumentException.class, () -> service.decrypt(new byte[0]));
        assertThrows(IllegalArgumentException.class, () -> service.decrypt(shortArray));
    }

    @Test
    void encryptShouldThrowWhenPlaintextIsNullOrBlank() {
        String masterKey =
                "5GO1rakIkNe5P13yURb+JAqtjt0sjxguLsjg9XSYHO4=";

        SecretEncryptionService service =
                new SecretEncryptionService(masterKey);

        assertThrows(IllegalArgumentException.class, () -> service.encrypt(null));
        assertThrows(IllegalArgumentException.class, () -> service.encrypt(""));
        assertThrows(IllegalArgumentException.class, () -> service.encrypt("   "));
    }

    @Test
    void constructorShouldThrowWhenMasterKeyIsInvalid() {
        // 16 bytes encoded in Base64 (wrong length for AES-256)
        String shortKeyBase64 = "MDEyMzQ1Njc4OWFiY2RlZg==";
        assertThrows(
                IllegalArgumentException.class,
                () -> new SecretEncryptionService(shortKeyBase64)
        );

        assertThrows(
                IllegalArgumentException.class,
                () -> new SecretEncryptionService("not-valid-base64!!!")
        );
    }
}