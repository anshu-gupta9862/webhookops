package com.anshu.webhookops.controller;

import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.bind.annotation.GetMapping;
import com.anshu.webhookops.dto.PingResponse;
import java.time.Clock;
import java.time.Instant;
@RestController
public class SystemController {
    private final Clock clock;

    public SystemController(Clock clock) {
        this.clock = clock;
    }
    @GetMapping("/api/v1/system/ping")
    public PingResponse ping() {
        return new PingResponse("UP", Instant.now(clock));
    }
}