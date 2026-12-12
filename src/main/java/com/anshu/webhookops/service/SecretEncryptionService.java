package com.anshu.webhookops.service;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import java.security.SecureRandom;
import java.util.Base64;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;

import javax.crypto.AEADBadTagException;
@Service
public class SecretEncryptionService {

    private final SecretKey masterKey;
    private final SecureRandom secureRandom = new SecureRandom();

    private static final int IV_LENGTH_BYTES = 12;
    private static final int AUTH_TAG_LENGTH_BITS = 128;
    private static final int AUTH_TAG_LENGTH_BYTES = 16;

    public SecretEncryptionService(
            @Value("${webhookops.encryption.master-key}") String masterKeyBase64
    ) {
        byte[] keyBytes = Base64.getDecoder().decode(masterKeyBase64);

        if (keyBytes.length != 32) {
            throw new IllegalArgumentException(
                    "AES-256 master key must contain exactly 32 bytes"
            );
        }

        this.masterKey = new SecretKeySpec(keyBytes, "AES");
    }

    public byte[] encrypt(String plaintext) {
        if (plaintext == null || plaintext.isBlank()) {
            throw new IllegalArgumentException("Plaintext signing secret must not be blank");
        }
        try {
            // Generate a fresh random IV for this encryption.
            byte[] iv = new byte[IV_LENGTH_BYTES];
            secureRandom.nextBytes(iv);

            // Create the AES-GCM cipher.
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");

            // Configure the authentication tag length and IV.
            GCMParameterSpec gcmSpec =
                    new GCMParameterSpec(AUTH_TAG_LENGTH_BITS, iv);

            // Initialize encryption.
            cipher.init(Cipher.ENCRYPT_MODE, masterKey, gcmSpec);

            // Encrypt the plaintext.
            // GCM automatically appends the authentication tag.
            byte[] ciphertextAndTag =
                    cipher.doFinal(plaintext.getBytes(StandardCharsets.UTF_8));

            // Combine IV + ciphertext + authentication tag.
            byte[] encryptedData = new byte[iv.length + ciphertextAndTag.length];

            System.arraycopy(iv, 0, encryptedData, 0, iv.length);

            System.arraycopy(
                    ciphertextAndTag, 0,
                    encryptedData, iv.length,
                    ciphertextAndTag.length
            );

            return encryptedData;

        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Failed to encrypt signing secret", e);
        }
    }

    public String decrypt(byte[] encryptedData) {
        if (encryptedData == null ||
                encryptedData.length < IV_LENGTH_BYTES + AUTH_TAG_LENGTH_BYTES) {
            throw new IllegalArgumentException("Invalid encrypted signing secret");
        }
        try {
            // Extract the IV from the beginning.
            byte[] iv = new byte[IV_LENGTH_BYTES];

            System.arraycopy(
                    encryptedData, 0,
                    iv, 0,
                    IV_LENGTH_BYTES
            );

            // Extract ciphertext + authentication tag.
            byte[] ciphertextAndTag = new byte[
                    encryptedData.length - IV_LENGTH_BYTES
                    ];

            System.arraycopy(
                    encryptedData, IV_LENGTH_BYTES,
                    ciphertextAndTag, 0,
                    ciphertextAndTag.length
            );

            // Create AES-GCM cipher.
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");

            GCMParameterSpec gcmSpec =
                    new GCMParameterSpec(AUTH_TAG_LENGTH_BITS, iv);

            // Initialize decryption with the same master key and IV.
            cipher.init(Cipher.DECRYPT_MODE, masterKey, gcmSpec);

            // Decrypt and verify the authentication tag.
            byte[] plaintext = cipher.doFinal(ciphertextAndTag);

            return new String(plaintext, StandardCharsets.UTF_8);

        }
        catch (AEADBadTagException e) {
            throw new IllegalArgumentException(
                    "Encrypted signing secret is invalid or has been modified"
            );
        }

        catch (GeneralSecurityException e) {
            throw new IllegalStateException(
                    "Failed to decrypt signing secret", e
            );
        }
    }


}