package com.anshu.webhookops.controller;

import com.anshu.webhookops.dto.CreateTenantUserRequest;
import com.anshu.webhookops.dto.UserResponse;
import com.anshu.webhookops.security.TenantPrincipal;
import com.anshu.webhookops.service.AuthService;
import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

import io.swagger.v3.oas.annotations.security.SecurityRequirement;

@RestController
@RequestMapping("/api/v1/tenant/users")
@SecurityRequirement(name = "bearerAuth")
public class TenantUserController {

    private final AuthService authService;

    public TenantUserController(AuthService authService) {
        this.authService = authService;
    }

    @PostMapping
    @PreAuthorize("hasRole('ADMIN')")
    @ResponseStatus(HttpStatus.CREATED)
    public UserResponse createTenantUser(
            @Valid @RequestBody CreateTenantUserRequest request,
            @AuthenticationPrincipal TenantPrincipal principal
    ) {
        return authService.createTenantUser(request, principal);
    }
}