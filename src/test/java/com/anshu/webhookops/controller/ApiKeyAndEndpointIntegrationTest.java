package com.anshu.webhookops.controller;

import com.jayway.jsonpath.JsonPath;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.transaction.annotation.Transactional;

import java.util.UUID;

import static org.hamcrest.Matchers.containsInAnyOrder;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.startsWith;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.patch;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
@Transactional
class ApiKeyAndEndpointIntegrationTest {

    @Autowired
    private MockMvc mockMvc;

    private String registerAdminAndGetToken(String tenantName) throws Exception {
        String email = "admin-" + UUID.randomUUID() + "@example.com";
        String body = """
            {
                "tenantName": "%s",
                "email": "%s",
                "password": "StrongPassword123!"
            }
            """.formatted(tenantName, email);

        String response = mockMvc.perform(post("/api/v1/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(body))
                .andExpect(status().isCreated())
                .andReturn()
                .getResponse()
                .getContentAsString();

        return JsonPath.read(response, "$.token");
    }

    private String createMemberAndGetToken(String adminToken) throws Exception {
        String email = "member-" + UUID.randomUUID() + "@example.com";
        String password = "StrongPassword123!";

        String createBody = """
            {
                "email": "%s",
                "password": "%s",
                "role": "MEMBER"
            }
            """.formatted(email, password);

        mockMvc.perform(post("/api/v1/tenant/users")
                        .header("Authorization", "Bearer " + adminToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(createBody))
                .andExpect(status().isCreated());

        String loginBody = """
            {
                "email": "%s",
                "password": "%s"
            }
            """.formatted(email, password);

        String loginResponse = mockMvc.perform(post("/api/v1/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(loginBody))
                .andExpect(status().isOk())
                .andReturn()
                .getResponse()
                .getContentAsString();

        return JsonPath.read(loginResponse, "$.token");
    }

    @Test
    void adminCanCreateListAndRevokeApiKeys() throws Exception {
        String adminToken = registerAdminAndGetToken("ApiKey Co");

        String createResponse = mockMvc.perform(post("/api/v1/api-keys")
                        .header("Authorization", "Bearer " + adminToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                            { "name": "CI Pipeline Key" }
                            """))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.name").value("CI Pipeline Key"))
                .andExpect(jsonPath("$.keyPrefix").isNotEmpty())
                .andExpect(jsonPath("$.apiKey", startsWith("whk_")))
                .andReturn()
                .getResponse()
                .getContentAsString();

        String keyId = JsonPath.read(createResponse, "$.id");

        mockMvc.perform(get("/api/v1/api-keys")
                        .header("Authorization", "Bearer " + adminToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$", hasSize(1)))
                .andExpect(jsonPath("$[0].id").value(keyId))
                .andExpect(jsonPath("$[0].apiKey").doesNotExist())
                .andExpect(jsonPath("$[0].keyHash").doesNotExist())
                .andExpect(jsonPath("$[0].revokedAt").isEmpty());

        mockMvc.perform(delete("/api/v1/api-keys/{id}", keyId)
                        .header("Authorization", "Bearer " + adminToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.id").value(keyId))
                .andExpect(jsonPath("$.revokedAt").isNotEmpty())
                .andExpect(jsonPath("$.apiKey").doesNotExist());
    }

    @Test
    void adminCanCrudEndpointsAndReplaceEventTypes() throws Exception {
        String adminToken = registerAdminAndGetToken("Endpoint Co");

        String createResponse = mockMvc.perform(post("/api/v1/endpoints")
                        .header("Authorization", "Bearer " + adminToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                            {
                                "url": "https://hooks.example.com/orders",
                                "description": "Order events",
                                "eventTypes": ["order.created", "order.paid"]
                            }
                            """))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.status").value("ACTIVE"))
                .andExpect(jsonPath("$.signingSecret", startsWith("whsec_")))
                .andExpect(jsonPath("$.eventTypes", containsInAnyOrder("order.created", "order.paid")))
                .andReturn()
                .getResponse()
                .getContentAsString();

        String endpointId = JsonPath.read(createResponse, "$.id");

        mockMvc.perform(get("/api/v1/endpoints")
                        .header("Authorization", "Bearer " + adminToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$", hasSize(1)))
                .andExpect(jsonPath("$[0].id").value(endpointId))
                .andExpect(jsonPath("$[0].signingSecret").doesNotExist())
                .andExpect(jsonPath("$[0].signingSecretEncrypted").doesNotExist());

        mockMvc.perform(get("/api/v1/endpoints/{id}", endpointId)
                        .header("Authorization", "Bearer " + adminToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.id").value(endpointId))
                .andExpect(jsonPath("$.signingSecret").doesNotExist());

        mockMvc.perform(patch("/api/v1/endpoints/{id}", endpointId)
                        .header("Authorization", "Bearer " + adminToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                            {
                                "url": "https://hooks.example.com/v2/orders",
                                "description": "Updated orders",
                                "status": "DISABLED",
                                "eventTypes": ["order.paid", "invoice.sent"]
                            }
                            """))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.url").value("https://hooks.example.com/v2/orders"))
                .andExpect(jsonPath("$.description").value("Updated orders"))
                .andExpect(jsonPath("$.status").value("DISABLED"))
                .andExpect(jsonPath("$.eventTypes", containsInAnyOrder("order.paid", "invoice.sent")))
                .andExpect(jsonPath("$.signingSecret").doesNotExist());

        mockMvc.perform(delete("/api/v1/endpoints/{id}", endpointId)
                        .header("Authorization", "Bearer " + adminToken))
                .andExpect(status().isNoContent());

        mockMvc.perform(get("/api/v1/endpoints/{id}", endpointId)
                        .header("Authorization", "Bearer " + adminToken))
                .andExpect(status().isNotFound());
    }

    @Test
    void memberIsBlockedFromWritesButCanReadEndpoints() throws Exception {
        String adminToken = registerAdminAndGetToken("RBAC Co");
        String memberToken = createMemberAndGetToken(adminToken);

        String keyResponse = mockMvc.perform(post("/api/v1/api-keys")
                        .header("Authorization", "Bearer " + adminToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                            { "name": "Admin Key" }
                            """))
                .andExpect(status().isCreated())
                .andReturn()
                .getResponse()
                .getContentAsString();
        String keyId = JsonPath.read(keyResponse, "$.id");

        String endpointResponse = mockMvc.perform(post("/api/v1/endpoints")
                        .header("Authorization", "Bearer " + adminToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                            {
                                "url": "https://hooks.example.com/events",
                                "eventTypes": ["user.created"]
                            }
                            """))
                .andExpect(status().isCreated())
                .andReturn()
                .getResponse()
                .getContentAsString();
        String endpointId = JsonPath.read(endpointResponse, "$.id");

        // MEMBER blocked on all API key routes
        mockMvc.perform(post("/api/v1/api-keys")
                        .header("Authorization", "Bearer " + memberToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                            { "name": "Nope" }
                            """))
                .andExpect(status().isForbidden());

        mockMvc.perform(get("/api/v1/api-keys")
                        .header("Authorization", "Bearer " + memberToken))
                .andExpect(status().isForbidden());

        mockMvc.perform(delete("/api/v1/api-keys/{id}", keyId)
                        .header("Authorization", "Bearer " + memberToken))
                .andExpect(status().isForbidden());

        // MEMBER blocked on endpoint writes
        mockMvc.perform(post("/api/v1/endpoints")
                        .header("Authorization", "Bearer " + memberToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                            {
                                "url": "https://hooks.example.com/nope",
                                "eventTypes": ["user.created"]
                            }
                            """))
                .andExpect(status().isForbidden());

        mockMvc.perform(patch("/api/v1/endpoints/{id}", endpointId)
                        .header("Authorization", "Bearer " + memberToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                            { "status": "DISABLED" }
                            """))
                .andExpect(status().isForbidden());

        mockMvc.perform(delete("/api/v1/endpoints/{id}", endpointId)
                        .header("Authorization", "Bearer " + memberToken))
                .andExpect(status().isForbidden());

        // MEMBER allowed on endpoint reads (never sees signingSecret)
        mockMvc.perform(get("/api/v1/endpoints")
                        .header("Authorization", "Bearer " + memberToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$", hasSize(1)))
                .andExpect(jsonPath("$[0].signingSecret").doesNotExist());

        mockMvc.perform(get("/api/v1/endpoints/{id}", endpointId)
                        .header("Authorization", "Bearer " + memberToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.id").value(endpointId))
                .andExpect(jsonPath("$.signingSecret").doesNotExist());
    }

    @Test
    void crossTenantAccessReturnsNotFoundAndEmptyLists() throws Exception {
        String tenantAToken = registerAdminAndGetToken("Tenant A");
        String tenantBToken = registerAdminAndGetToken("Tenant B");

        String keyResponse = mockMvc.perform(post("/api/v1/api-keys")
                        .header("Authorization", "Bearer " + tenantAToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                            { "name": "Tenant A Key" }
                            """))
                .andExpect(status().isCreated())
                .andReturn()
                .getResponse()
                .getContentAsString();
        String tenantAKeyId = JsonPath.read(keyResponse, "$.id");

        String endpointResponse = mockMvc.perform(post("/api/v1/endpoints")
                        .header("Authorization", "Bearer " + tenantAToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                            {
                                "url": "https://hooks.tenant-a.example.com/webhook",
                                "eventTypes": ["payment.succeeded"]
                            }
                            """))
                .andExpect(status().isCreated())
                .andReturn()
                .getResponse()
                .getContentAsString();
        String tenantAEndpointId = JsonPath.read(endpointResponse, "$.id");

        // Tenant B cannot see or revoke Tenant A's API key
        mockMvc.perform(get("/api/v1/api-keys")
                        .header("Authorization", "Bearer " + tenantBToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$", hasSize(0)));

        mockMvc.perform(delete("/api/v1/api-keys/{id}", tenantAKeyId)
                        .header("Authorization", "Bearer " + tenantBToken))
                .andExpect(status().isNotFound());

        // Tenant B cannot list, get, patch, or delete Tenant A's endpoint
        mockMvc.perform(get("/api/v1/endpoints")
                        .header("Authorization", "Bearer " + tenantBToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$", hasSize(0)));

        mockMvc.perform(get("/api/v1/endpoints/{id}", tenantAEndpointId)
                        .header("Authorization", "Bearer " + tenantBToken))
                .andExpect(status().isNotFound());

        mockMvc.perform(patch("/api/v1/endpoints/{id}", tenantAEndpointId)
                        .header("Authorization", "Bearer " + tenantBToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                            { "status": "DISABLED" }
                            """))
                .andExpect(status().isNotFound());

        mockMvc.perform(delete("/api/v1/endpoints/{id}", tenantAEndpointId)
                        .header("Authorization", "Bearer " + tenantBToken))
                .andExpect(status().isNotFound());
    }
}