package edu.cit.alvarado.phishmenot;

import java.util.TimeZone;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.ConfigurationPropertiesScan;

@SpringBootApplication
@ConfigurationPropertiesScan
public class PhishMeNotApplication {

    public static void main(String[] args) {
        // All timestamps (created_at, last_login_at) are stored and returned in UTC.
        TimeZone.setDefault(TimeZone.getTimeZone("UTC"));
        // Safety net: any outbound HTTP call that does not set its own timeouts (e.g. Spring Security
        // downloading Google's ID-token signing keys) gives up after these instead of waiting forever.
        System.setProperty("sun.net.client.defaultConnectTimeout",
                System.getProperty("sun.net.client.defaultConnectTimeout", "5000"));
        System.setProperty("sun.net.client.defaultReadTimeout",
                System.getProperty("sun.net.client.defaultReadTimeout", "10000"));
        SpringApplication.run(PhishMeNotApplication.class, args);
    }
}
