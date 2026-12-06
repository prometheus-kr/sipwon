package io.github.prometheuskr.sipwon.ex.endpoint;

import java.util.Map;

import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import io.github.prometheuskr.sipwon.ex.service.HsmDemoService;
import lombok.extern.slf4j.Slf4j;

/**
 * REST endpoints that exercise the SIPWON starter against a real HSM.
 * <p>
 * Example:
 * 
 * <pre>
 * curl -X POST http://localhost:8080/api/encrypt \
 *   -H "Content-Type: application/json" \
 *   -d '{"tokenLabel":"test","keyLabel":"testAesKey","keyType":"AES","mode":"ECB","data":"00112233445566778899AABBCCDDEEFF"}'
 * </pre>
 */
@Slf4j
@RestController
@RequestMapping("/api")
public class HsmController {

    private final HsmDemoService hsmDemoService;

    public HsmController(HsmDemoService hsmDemoService) {
        this.hsmDemoService = hsmDemoService;
    }

    @PostMapping("/encrypt")
    public Map<String, String> encrypt(@RequestBody HsmCryptoRequest request) throws Exception {
        String result = hsmDemoService.encrypt(
                request.tokenLabel(), request.keyLabel(), request.keyType(), request.mode(), request.data());
        return Map.of("result", result);
    }

    @PostMapping("/decrypt")
    public Map<String, String> decrypt(@RequestBody HsmCryptoRequest request) throws Exception {
        String result = hsmDemoService.decrypt(
                request.tokenLabel(), request.keyLabel(), request.keyType(), request.mode(), request.data());
        return Map.of("result", result);
    }
}
