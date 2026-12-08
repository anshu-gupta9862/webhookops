package com.anshu.webhookops.auth;

import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.test.web.servlet.MockMvc;

import org.springframework.http.MediaType;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.util.UUID;
import org.junit.jupiter.api.Test;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import java.util.Base64;

@SpringBootTest
@AutoConfigureMockMvc
@Transactional
class AuthIntegrationTest {
    @Autowired
    private MockMvc mockMvc;

    @Test
    void registerShouldCreateTenantAndAdmin() throws Exception {

        String email = "admin-" + UUID.randomUUID() + "@example.com";

        String requestBody = """
            {
                "tenantName": "Test Company",
                "email": "%s",
                "password": "StrongPassword123!"
            }
            """.formatted(email);

        mockMvc.perform(post("/api/v1/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(requestBody))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.user.role").value("ADMIN"))
                .andExpect(jsonPath("$.user.email").value(email))
                .andExpect(jsonPath("$.token").isNotEmpty());
    }
    @Test
    void loginShouldReturnJwtForValidCredentials() throws Exception {

        String email = "login-" + UUID.randomUUID() + "@example.com";
        String password = "StrongPassword123!";

        // First, create a user for this test.
        String registerBody = """
            {
                "tenantName": "Login Test Company",
                "email": "%s",
                "password": "%s"
            }
            """.formatted(email, password);

        mockMvc.perform(post("/api/v1/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(registerBody))
                .andExpect(status().isCreated());

        // Now, log in using the same credentials.
        String loginBody = """
            {
                "email": "%s",
                "password": "%s"
            }
            """.formatted(email, password);

        mockMvc.perform(post("/api/v1/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(loginBody))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.token").isNotEmpty())
                .andExpect(jsonPath("$.tokenType").value("Bearer"))
                .andExpect(jsonPath("$.user.email").value(email));
    }

    @Test
    void validJwtShouldAccessCurrentUser() throws Exception {

        String email = "jwt-" + UUID.randomUUID() + "@example.com";

        String registerBody = """
            {
                "tenantName": "JWT Test Company",
                "email": "%s",
                "password": "StrongPassword123!"
            }
            """.formatted(email);

        String responseBody = mockMvc.perform(post("/api/v1/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(registerBody))
                .andExpect(status().isCreated())
                .andReturn()
                .getResponse()
                .getContentAsString();

        String token = com.jayway.jsonpath.JsonPath.read(responseBody, "$.token");

        mockMvc.perform(get("/api/v1/auth/me")
                        .header("Authorization", "Bearer " + token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.email").value(email))
                .andExpect(jsonPath("$.role").value("ADMIN"));
    }

    @Test
    void missingJwtShouldReturnUnauthorized() throws Exception {

        mockMvc.perform(get("/api/v1/auth/me"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.status").value(401))
                .andExpect(jsonPath("$.error").value("Unauthorized"));
    }
    @Test
    void tamperedJwtShouldReturnUnauthorized() throws Exception {

        String email = "tamper-" + UUID.randomUUID() + "@example.com";

        String registerBody = """
            {
                "tenantName": "Tamper Test Company",
                "email": "%s",
                "password": "StrongPassword123!"
            }
            """.formatted(email);

        String responseBody = mockMvc.perform(post("/api/v1/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(registerBody))
                .andExpect(status().isCreated())
                .andReturn()
                .getResponse()
                .getContentAsString();

        String token = com.jayway.jsonpath.JsonPath.read(responseBody, "$.token");

        // Split the JWT into its three parts.
        String[] parts = token.split("\\.");

        // Decode and modify the signature.
        byte[] signature = Base64.getUrlDecoder().decode(parts[2]);
        signature[0] ^= 1;

        // Rebuild the JWT with the modified signature.
        String tamperedToken = parts[0] + "." + parts[1] + "."
                + Base64.getUrlEncoder().withoutPadding().encodeToString(signature);

        mockMvc.perform(get("/api/v1/auth/me")
                        .header("Authorization", "Bearer " + tamperedToken))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.status").value(401));
    }

    @Test
    void memberShouldNotCreateTenantUsers() throws Exception {

        String adminEmail = "admin-" + UUID.randomUUID() + "@example.com";
        String password = "StrongPassword123!";

        // Register an ADMIN.
        String registerBody = """
            {
                "tenantName": "Authorization Test Company",
                "email": "%s",
                "password": "%s"
            }
            """.formatted(adminEmail, password);

        String adminResponse = mockMvc.perform(post("/api/v1/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(registerBody))
                .andExpect(status().isCreated())
                .andReturn()
                .getResponse()
                .getContentAsString();

        String adminToken =
                com.jayway.jsonpath.JsonPath.read(adminResponse, "$.token");

        // ADMIN creates a MEMBER.
        String memberEmail = "member-" + UUID.randomUUID() + "@example.com";

        String createMemberBody = """
            {
                "email": "%s",
                "password": "%s",
                "role": "MEMBER"
            }
            """.formatted(memberEmail, password);

        mockMvc.perform(post("/api/v1/tenant/users")
                        .header("Authorization", "Bearer " + adminToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(createMemberBody))
                .andExpect(status().isCreated());

        // MEMBER logs in.
        String loginBody = """
            {
                "email": "%s",
                "password": "%s"
            }
            """.formatted(memberEmail, password);

        String memberResponse = mockMvc.perform(post("/api/v1/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(loginBody))
                .andExpect(status().isOk())
                .andReturn()
                .getResponse()
                .getContentAsString();

        String memberToken =
                com.jayway.jsonpath.JsonPath.read(memberResponse, "$.token");

        // MEMBER attempts to create another user.
        String anotherUserBody = """
            {
                "email": "another-%s@example.com",
                "password": "%s",
                "role": "MEMBER"
            }
            """.formatted(UUID.randomUUID(), password);

        mockMvc.perform(post("/api/v1/tenant/users")
                        .header("Authorization", "Bearer " + memberToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(anotherUserBody))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.status").value(403));
    }


}
