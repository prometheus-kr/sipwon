# SIPWON Example

A minimal Spring Boot application that consumes the
[`sipwon-spring-boot-starter`](../sipwon-starter) to perform HSM-backed
encryption/decryption over a PKCS#11 device.

It verifies that the starter is wired correctly from a downstream consumer's
point of view: the auto-configured `HsmSessionFactoryRegistry` bean is injected,
a session is opened against the HSM, a key is looked up, and a cipher operation
is executed.

## Project layout

```
sipwon-example/
  ex-sipwon/                      # the example Spring Boot module
    src/main/java/.../Main.java            # @SpringBootApplication
    src/main/java/.../service/HsmDemoService.java
    src/main/java/.../endpoint/HsmController.java
    src/main/resources/application.yml     # HSM configuration
  run.ps1                         # build libraries + run the example
```

## Prerequisites

- JDK 25 and Maven on `PATH`.
- A working HSM whose PKCS#11 library (`cryptoki.dll`) is reachable, with a
  token and key that match [`application.yml`](ex-sipwon/src/main/resources/application.yml).

## Configuration

Edit `ex-sipwon/src/main/resources/application.yml` to match your HSM:

```yaml
sipwon:
  configs:
    hsm1:
      pkcs11-library-path: cryptoki.dll   # name on PATH or absolute path
      token-label-and-pin:
        - token-label: test
          pin: 1111
      use-cache-key: false
```

With `use-cache-key: false` the PKCS#11 library is only loaded at startup; the
login and key lookup happen on demand when a request is served.

## Run

```powershell
./run.ps1
```

This installs `sipwon` and `sipwon-spring-boot-starter` into the local Maven
repository, then starts the example on `http://localhost:8080`.

## Try it

```bash
# Encrypt
curl -X POST http://localhost:8080/api/encrypt \
  -H "Content-Type: application/json" \
  -d '{"tokenLabel":"test","keyLabel":"testAesKey","keyType":"AES","mode":"ECB","data":"00112233445566778899AABBCCDDEEFF"}'

# Decrypt (feed the result of the previous call)
curl -X POST http://localhost:8080/api/decrypt \
  -H "Content-Type: application/json" \
  -d '{"tokenLabel":"test","keyLabel":"testAesKey","keyType":"AES","mode":"ECB","data":"<cipher-text-hex>"}'
```

`keyType` accepts `DES`, `DDES`, `TDES`, `AES`, `SEED`; `mode` accepts `ECB`, `CBC`.

The app also exposes `http://localhost:8080/actuator/health`.
