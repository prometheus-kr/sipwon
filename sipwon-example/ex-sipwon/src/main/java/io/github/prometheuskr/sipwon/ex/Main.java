package io.github.prometheuskr.sipwon.ex;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

/**
 * Entry point for the SIPWON example application.
 * <p>
 * The {@code sipwon-spring-boot-starter} is auto-configured, so a
 * {@link io.github.prometheuskr.sipwon.autoconfig.HsmSessionFactoryRegistry}
 * bean is created from the {@code sipwon.*} properties and made available for injection.
 */
@SpringBootApplication
public class Main {
    public static void main(final String[] args) {
        SpringApplication.run(Main.class, args);
    }
}
