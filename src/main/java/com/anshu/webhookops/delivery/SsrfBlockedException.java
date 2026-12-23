package com.anshu.webhookops.delivery;

import java.net.UnknownHostException;

public class SsrfBlockedException extends UnknownHostException {

    public SsrfBlockedException(String message) {
        super(message);
    }
}