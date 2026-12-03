package com.example.stepup;

import jakarta.servlet.http.HttpServletRequest;
import net.shibboleth.utilities.java.support.xml.ParserPool;
import org.opensaml.core.xml.config.XMLObjectProviderRegistrySupport;
import org.opensaml.saml.saml2.core.*;
import org.opensaml.saml.saml2.core.impl.AuthnContextClassRefBuilder;
import org.opensaml.saml.saml2.core.impl.RequestedAuthnContextBuilder;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpStatus;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.core.Authentication;
import org.springframework.security.saml2.provider.service.registration.RelyingPartyRegistrationRepository;
import org.springframework.security.saml2.provider.service.web.authentication.OpenSaml4AuthenticationRequestResolver;
import org.springframework.security.saml2.provider.service.web.authentication.Saml2AuthenticationRequestResolver;
import org.springframework.security.web.AuthenticationEntryPoint;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.AuthenticationFailureHandler;
import org.springframework.security.web.authentication.AuthenticationSuccessHandler;
import org.w3c.dom.Document;
import org.w3c.dom.Element;

import java.io.ByteArrayInputStream;
import java.time.Instant;
import java.util.Base64;

@Configuration
public class SecurityConfig {

    /** Session attribute holding the timestamp of the last successful step-up. */
    public static final String STEPUP_TIMESTAMP = "STEPUP_AUTHENTICATED_AT";
    /** Session attribute holding where to send the user after step-up. */
    public static final String STEPUP_REDIRECT_AFTER = "STEPUP_REDIRECT_AFTER";

    /** Session attribute marking an in-flight step-up authentication request. */
    public static final String STEPUP_PENDING = "STEPUP_PENDING";

    /**
     * Custom request resolver: plain logins request the BASE context class
     * (e.g. urn:keycloak:loa:1 = password only). Step-up requests
     * (?stepup=true, set by the controller / entry point) additionally carry
     * ForceAuthn=true and the MFA context class (e.g. urn:keycloak:loa:2),
     * so the IdP re-authenticates the user with MFA even if an SSO session
     * exists there.
     */
    @Bean
    public Saml2AuthenticationRequestResolver authenticationRequestResolver(
            RelyingPartyRegistrationRepository repo,
            StepUpApplication.StepUpProperties props) {

        OpenSaml4AuthenticationRequestResolver delegate =
                new OpenSaml4AuthenticationRequestResolver(repo);

        delegate.setAuthnRequestCustomizer(context -> {
            AuthnRequest authnRequest = context.getAuthnRequest();
            boolean stepUp = context.getRequest().getParameter("stepup") != null;
            if (stepUp) {
                // mark the session: the next successful SAML response answers
                // a ForceAuthn+MFA request and counts as a step-up
                context.getRequest().getSession(true).setAttribute(STEPUP_PENDING, Boolean.TRUE);
            }

            RequestedAuthnContext requested = new RequestedAuthnContextBuilder().buildObject();
            AuthnContextClassRef classRef = new AuthnContextClassRefBuilder().buildObject();
            // step-up: MFA class + ForceAuthn; plain login: base class
            classRef.setURI(stepUp ? props.getContextClass() : props.getBaseContextClass());
            requested.getAuthnContextClassRefs().add(classRef);
            requested.setComparison(AuthnContextComparisonTypeEnumeration.EXACT);
            authnRequest.setRequestedAuthnContext(requested);
            if (stepUp) {
                // Force the IdP to re-authenticate the user (step-up)
                authnRequest.setForceAuthn(true);
            }
        });

        return delegate;
    }

    @Bean
    public SecurityFilterChain filterChain(HttpSecurity http,
            Saml2AuthenticationRequestResolver resolver,
            StepUpApplication.StepUpProperties props) throws Exception {

        http
            .authorizeHttpRequests(auth -> auth
                .requestMatchers("/error").permitAll()
                .requestMatchers("/sensitive/**").authenticated()
                .anyRequest().authenticated())
            .saml2Login(saml2 -> saml2
                .authenticationRequestResolver(resolver)
                .successHandler(stepUpAwareSuccessHandler(props))
                .failureHandler(stepUpFailureHandler()));
            // NOTE: unauthenticated users get the DEFAULT saml2Login entry point
            // (plain SSO, no ForceAuthn). Step-up is triggered only by
            // StepUpController's StepUpRequiredException handler, which redirects
            // to /saml2/authenticate/myidp?stepup=true.

        return http.build();
    }

    /**
     * Success handler: if the assertion carries the MFA AuthnContext class,
     * stamp the step-up timestamp into the session.
     */
    private AuthenticationSuccessHandler stepUpAwareSuccessHandler(
            StepUpApplication.StepUpProperties props) {
        return (request, response, authentication) -> {
            boolean mfaContext = hasMfaContextClass(request, props.getContextClass());
            boolean stepUpPending = Boolean.TRUE.equals(
                    request.getSession(true).getAttribute(STEPUP_PENDING));
            request.getSession(true).removeAttribute(STEPUP_PENDING);
            // A step-up is recognized either by the MFA AuthnContext class in
            // the assertion, or by the fact that the assertion answers a
            // ForceAuthn+MFA request (some IdPs, e.g. Keycloak, do not echo
            // the AuthnContextClassRef in SAML assertions).
            if (mfaContext || stepUpPending) {
                request.getSession(true)
                       .setAttribute(STEPUP_TIMESTAMP, Instant.now());
            }
            String target = (String) request.getSession().getAttribute(STEPUP_REDIRECT_AFTER);
            request.getSession().removeAttribute(STEPUP_REDIRECT_AFTER);
            response.sendRedirect(target != null ? target : "/");
        };
    }

    /**
     * Inspect the raw SAMLResponse POST parameter and check whether any
     * AuthnStatement carries the requested MFA AuthnContextClassRef.
     */
    private boolean hasMfaContextClass(HttpServletRequest request, String contextClass) {
        try {
            String encoded = request.getParameter("SAMLResponse");
            if (encoded == null) {
                return false;
            }
            byte[] xml = Base64.getDecoder().decode(encoded);
            ParserPool parserPool = XMLObjectProviderRegistrySupport.getParserPool();
            Document document = parserPool.parse(new ByteArrayInputStream(xml));
            Element root = document.getDocumentElement();
            Response response = (Response) XMLObjectProviderRegistrySupport
                    .getUnmarshallerFactory().getUnmarshaller(root).unmarshall(root);

            for (Assertion assertion : response.getAssertions()) {
                for (AuthnStatement statement : assertion.getAuthnStatements()) {
                    AuthnContext ctx = statement.getAuthnContext();
                    if (ctx == null || ctx.getAuthnContextClassRef() == null) {
                        continue;
                    }
                    if (contextClass.equals(ctx.getAuthnContextClassRef().getURI())) {
                        return true;
                    }
                }
            }
            return false;
        } catch (Exception e) {
            return false;
        }
    }

    /**
     * Entry point used when a step-up is required while the user is already
     * logged in: remember the target URL, then start a ForceAuthn SAML flow.
     * (Currently invoked indirectly via the controller's exception handler;
     * kept for reuse if you want an explicit /stepup/login endpoint.)
     */
    private AuthenticationEntryPoint stepUpEntryPoint() {
        return (request, response, authException) -> {
            request.getSession(true)
                   .setAttribute(STEPUP_REDIRECT_AFTER, request.getRequestURI());
            // ?stepup=true makes the request resolver add ForceAuthn + MFA context
            response.sendRedirect("/saml2/authenticate/myidp?stepup=true");
        };
    }

    /** Failure handler: IdP refused or failed the MFA step-up. */
    private AuthenticationFailureHandler stepUpFailureHandler() {
        return (request, response, exception) -> {
            response.setStatus(HttpStatus.FORBIDDEN.value());
            response.setContentType("text/plain;charset=UTF-8");
            response.getWriter().write(
                "Step-up authentication required but failed: " + exception.getMessage());
        };
    }
}
