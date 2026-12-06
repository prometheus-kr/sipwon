package io.github.prometheuskr.sipwon.ex.endpoint;

import io.github.prometheuskr.sipwon.constant.HsmKeyType;
import io.github.prometheuskr.sipwon.constant.HsmMechanism.HsmCypherMode;

/**
 * Request body for the HSM encrypt/decrypt endpoints.
 *
 * @param tokenLabel
 *            the token label configured under {@code sipwon.configs.*.token-label-and-pin}
 * @param keyLabel
 *            the label of the key stored on the HSM token
 * @param keyType
 *            the key type (DES, DDES, TDES, AES, SEED)
 * @param mode
 *            the cipher block mode (ECB, CBC)
 * @param data
 *            the hex-encoded payload to encrypt or decrypt
 */
public record HsmCryptoRequest(
        String tokenLabel,
        String keyLabel,
        HsmKeyType keyType,
        HsmCypherMode mode,
        String data) {
}
