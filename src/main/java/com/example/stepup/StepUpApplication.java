package com.example.stepup;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.context.annotation.Bean;

@SpringBootApplication
public class StepUpApplication {

    public static void main(String[] args) {
        SpringApplication.run(StepUpApplication.class, args);
    }

    @Bean
    @ConfigurationProperties("stepup")
    public StepUpProperties stepUpProperties() {
        return new StepUpProperties();
    }

    public static class StepUpProperties {
        /** validity window of a step-up authentication, in seconds */
        private long maxAge = 300;

        /** SAML AuthnContextClassRef that indicates MFA at the IdP */
        private String contextClass =
                "urn:keycloak:loa:2";

        /** AuthnContextClassRef requested for a plain (non step-up) login */
        private String baseContextClass =
                "urn:keycloak:loa:1";

        public long getMaxAge() { return maxAge; }
        public void setMaxAge(long maxAge) { this.maxAge = maxAge; }
        public String getContextClass() { return contextClass; }
        public void setContextClass(String contextClass) { this.contextClass = contextClass; }
        public String getBaseContextClass() { return baseContextClass; }
        public void setBaseContextClass(String baseContextClass) { this.baseContextClass = baseContextClass; }
    }
}
