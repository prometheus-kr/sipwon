package io.github.prometheuskr.sipwon.ex.service;

import org.springframework.stereotype.Service;

import io.github.prometheuskr.sipwon.autoconfig.HsmSessionFactoryRegistry;
import io.github.prometheuskr.sipwon.constant.HsmKeyType;
import io.github.prometheuskr.sipwon.constant.HsmMechanism.HsmCypherMode;
import io.github.prometheuskr.sipwon.key.HsmKey;
import io.github.prometheuskr.sipwon.session.HsmSession;
import io.github.prometheuskr.sipwon.session.HsmSessionFactory;
import lombok.extern.slf4j.Slf4j;

/**
 * Thin service that demonstrates how an application consumes the SIPWON starter.
 * <p>
 * It resolves an {@link HsmSessionFactory} by token label through the auto-configured
 * {@link HsmSessionFactoryRegistry}, opens a short-lived {@link HsmSession}, looks up a
 * key on the HSM and performs the requested cryptographic operation.
 */
@Slf4j
@Service
public class HsmDemoService {

    private final HsmSessionFactoryRegistry registry;

    public HsmDemoService(HsmSessionFactoryRegistry registry) {
        this.registry = registry;
    }

    /**
     * Encrypts the given data with the key identified by {@code keyLabel}/{@code keyType}.
     */
    public String encrypt(String tokenLabel, String keyLabel, HsmKeyType keyType, HsmCypherMode mode, String data)
            throws Exception {
        log.debug("encrypt: token={}, key={}, type={}, mode={}", tokenLabel, keyLabel, keyType, mode);
        HsmSessionFactory factory = registry.getFactory(tokenLabel);
        try (HsmSession session = factory.getHsmSession()) {
            HsmKey key = session.findHsmKey(keyLabel, keyType);
            return key.encrypt(data, mode);
        }
    }

    /**
     * Decrypts the given data with the key identified by {@code keyLabel}/{@code keyType}.
     */
    public String decrypt(String tokenLabel, String keyLabel, HsmKeyType keyType, HsmCypherMode mode, String data)
            throws Exception {
        log.debug("decrypt: token={}, key={}, type={}, mode={}", tokenLabel, keyLabel, keyType, mode);
        HsmSessionFactory factory = registry.getFactory(tokenLabel);
        try (HsmSession session = factory.getHsmSession()) {
            HsmKey key = session.findHsmKey(keyLabel, keyType);
            return key.decrypt(data, mode);
        }
    }
}
