package com.anshu.webhookops.repository;

import com.anshu.webhookops.entity.ApiKey;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface ApiKeyRepository extends JpaRepository<ApiKey, UUID> {

    List<ApiKey> findAllByTenant_Id(UUID tenantId);

    Optional<ApiKey> findByIdAndTenant_Id(UUID id, UUID tenantId);
}