package com.anshu.webhookops.controller;

import com.jayway.jsonpath.JsonPath;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.transaction.annotation.Transactional;

import java.util.UUID;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.patch;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
@Transactional
class EndpointSsrfValidationIntegrationTest {

    @Autowired
    private MockMvc mockMvc;

    private String registerAdminAndGetToken() throws Exception {
        String email = "ssrf-admin-" + UUID.randomUUID() + "@example.com";
        String body = """
            {
                "tenantName": "SSRF Test Co",
                "email": "%s",
                "password": "StrongPassword123!"
            }
            """.formatted(email);

        String response = mockMvc.perform(post("/api/v1/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(body))
                .andExpect(status().isCreated())
                .andReturn()
                .getResponse()
                .getContentAsString();

        return JsonPath.read(response, "$.token");
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "https://sandbox.webhookops.internal/200",
            "https://sandbox.webhookops.internal/500",
            "https://sandbox.webhookops.internal/429?retryAfter=15",
            "https://sandbox.webhookops.internal/timeout",
            "https://sandbox.webhookops.internal/flaky/demo?failCount=2"
    })
    void acceptsValidInternalSandboxUrls(String sandboxUrl) throws Exception {
        String token = registerAdminAndGetToken();

        mockMvc.perform(post("/api/v1/endpoints")
                        .header("Authorization", "Bearer " + token)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                            {
                                "url": "%s",
                                "description": "Sandbox test",
                                "eventTypes": ["order.created"]
                            }
                            """.formatted(sandboxUrl)))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.url").value(sandboxUrl));
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "http://localhost:8080/hook",
            "http://sub.localhost/hook",
            "http://127.0.0.1:8080/hook",
            "http://169.254.169.254/latest/meta-data/",
            "http://10.0.0.5/internal",
            "http://192.168.1.10/admin",
            "http://100.64.0.1/cgnat",
            "http://[::1]:8080/hook",
            "http://[::ffff:127.0.0.1]/hook",
            "http://[::ffff:169.254.169.254]/latest/meta-data/",
            "http://2130706433/decimal-loopback",
            "http://0177.0.0.1/octal-loopback",
            "http://metadata.google.internal/computeMetadata/v1/",
            "file:///etc/passwd",
            "ftp://example.com/hook",
            "https://sandbox.webhookops.internal/invalid-mode"
    })
    void rejectsBlockedOrInvalidUrlsAtRegistration(String badUrl) throws Exception {
        String token = registerAdminAndGetToken();

        mockMvc.perform(post("/api/v1/endpoints")
                        .header("Authorization", "Bearer " + token)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                            {
                                "url": "%s",
                                "eventTypes": ["order.created"]
                            }
                            """.formatted(badUrl)))
                .andExpect(status().isBadRequest());
    }

    @Test
    void rejectsBlockedUrlDuringEndpointPatch() throws Exception {
        String token = registerAdminAndGetToken();

        String createResponse = mockMvc.perform(post("/api/v1/endpoints")
                        .header("Authorization", "Bearer " + token)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                            {
                                "url": "https://hooks.example.com/valid",
                                "eventTypes": ["order.created"]
                            }
                            """))
                .andExpect(status().isCreated())
                .andReturn()
                .getResponse()
                .getContentAsString();

        String endpointId = JsonPath.read(createResponse, "$.id");

        mockMvc.perform(patch("/api/v1/endpoints/{id}", endpointId)
                        .header("Authorization", "Bearer " + token)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                            {
                                "url": "http://169.254.169.254/latest/meta-data/"
                            }
                            """))
                .andExpect(status().isBadRequest());
    }
}