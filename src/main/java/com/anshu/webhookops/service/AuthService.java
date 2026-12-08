package com.anshu.webhookops.service;

import com.anshu.webhookops.repository.TenantRepository;
import com.anshu.webhookops.repository.UserRepository;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

import java.time.Clock;

import com.anshu.webhookops.dto.AuthResponse;
import com.anshu.webhookops.dto.RegisterRequest;
import com.anshu.webhookops.dto.UserResponse;
import com.anshu.webhookops.entity.Role;
import com.anshu.webhookops.entity.Tenant;
import com.anshu.webhookops.entity.User;
import org.springframework.transaction.annotation.Transactional;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Locale;
import java.util.UUID;

import com.anshu.webhookops.dto.LoginRequest;
import com.anshu.webhookops.security.TenantPrincipal;

import com.anshu.webhookops.dto.CreateTenantUserRequest;

import com.anshu.webhookops.exception.EmailAlreadyExistsException;
import com.anshu.webhookops.exception.InvalidCredentialsException;

import com.anshu.webhookops.exception.ResourceNotFoundException;

import com.anshu.webhookops.exception.BadRequestException;

@Service
public class AuthService {

    private final TenantRepository tenantRepository;
    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final JwtService jwtService;
    private final Clock clock;

    public AuthService(
            TenantRepository tenantRepository,
            UserRepository userRepository,
            PasswordEncoder passwordEncoder,
            JwtService jwtService,
            Clock clock
    ) {
        this.tenantRepository = tenantRepository;
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
        this.jwtService = jwtService;
        this.clock = clock;
    }

    @Transactional
    public AuthResponse register(RegisterRequest request) {

        String email = request.email().trim().toLowerCase(Locale.ROOT);

        if (userRepository.existsByEmail(email)) {
            throw new EmailAlreadyExistsException("Email is already registered");   }

        if (request.password().getBytes(StandardCharsets.UTF_8).length > 72) {
            throw new BadRequestException("Password exceeds BCrypt's 72-byte limit");
        }

        Instant now = clock.instant();

        Tenant tenant = new Tenant(
                UUID.randomUUID(),
                request.tenantName().trim(),
                now
        );

        tenantRepository.save(tenant);

        User user = new User(
                UUID.randomUUID(),
                tenant,
                email,
                passwordEncoder.encode(request.password()),
                Role.ADMIN,
                now
        );

        userRepository.save(user);

        String token = jwtService.generateToken(
                user.getId(),
                tenant.getId(),
                user.getRole()
        );

        UserResponse userResponse = new UserResponse(
                user.getId(),
                user.getEmail(),
                user.getRole(),
                tenant.getId(),
                user.getCreatedAt()
        );

        return new AuthResponse(token, "Bearer", userResponse);
    }

    public AuthResponse login(LoginRequest request) {

        String email = request.email().trim().toLowerCase(Locale.ROOT);

        User user = userRepository.findByEmail(email)
                .orElseThrow(() ->
                        new InvalidCredentialsException("Invalid email or password")
                );

        if (!passwordEncoder.matches(request.password(), user.getPasswordHash())) {
            throw new InvalidCredentialsException("Invalid email or password");
        }

        String token = jwtService.generateToken(
                user.getId(),
                user.getTenant().getId(),
                user.getRole()
        );

        UserResponse userResponse = new UserResponse(
                user.getId(),
                user.getEmail(),
                user.getRole(),
                user.getTenant().getId(),
                user.getCreatedAt()
        );

        return new AuthResponse(token, "Bearer", userResponse);
    }

    public UserResponse getCurrentUser(TenantPrincipal principal) {

        User user = userRepository.findById(principal.userId())
                .orElseThrow(() ->
                        new ResourceNotFoundException("User not found")
                );

        return new UserResponse(
                user.getId(),
                user.getEmail(),
                user.getRole(),
                user.getTenant().getId(),
                user.getCreatedAt()
        );
    }

    public UserResponse createTenantUser(
            CreateTenantUserRequest request,
            TenantPrincipal principal
    ) {

        String email = request.email().trim().toLowerCase(Locale.ROOT);

        if (userRepository.existsByEmail(email)) {
            throw new EmailAlreadyExistsException("Email is already registered");        }

        if (request.password().getBytes(StandardCharsets.UTF_8).length > 72) {
            throw new BadRequestException("Password exceeds BCrypt's 72-byte limit");
        }

        Tenant tenant = tenantRepository.findById(principal.tenantId())
                .orElseThrow(() ->
                        new ResourceNotFoundException("Tenant not found")
                );

        User user = new User(
                UUID.randomUUID(),
                tenant,
                email,
                passwordEncoder.encode(request.password()),
                request.role(),
                clock.instant()
        );

        userRepository.save(user);

        return new UserResponse(
                user.getId(),
                user.getEmail(),
                user.getRole(),
                tenant.getId(),
                user.getCreatedAt()
        );
    }
}