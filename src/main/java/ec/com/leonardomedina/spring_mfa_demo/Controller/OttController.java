package ec.com.leonardomedina.spring_mfa_demo.Controller;

import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.ott.DefaultOneTimeToken;
import org.springframework.security.authentication.ott.OneTimeToken;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.FactorGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.JwsHeader;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtEncoderParameters;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.time.Instant;
import java.util.*;
import java.util.stream.Stream;

import static java.util.Objects.isNull;
import static java.util.Objects.requireNonNull;
import static org.springframework.http.HttpHeaders.AUTHORIZATION;
import static org.springframework.security.oauth2.server.authorization.OAuth2ClientMetadataClaimNames.SCOPE;

@RestController
@RequestMapping("/ott")
@RequiredArgsConstructor
public class OttController {
    private final JwtEncoder jwtEncoder;
    // Simulating a database for OTTs
    private final Map<String, OneTimeToken> tokens = new HashMap<>();

    // Step 1: User requests an OTP
    @PostMapping
    void getOttCode() {
        var auth = SecurityContextHolder.getContext().getAuthentication();
        // Create a generic OTT
        var ott = new DefaultOneTimeToken(UUID.randomUUID().toString(), auth.getName(), Instant.now().plusSeconds(60));
        tokens.put(auth.getName(), ott);
        System.out.println("OPT: "+ ott.getTokenValue());
        // In a real app, you would SMS/Email this code to the user.
    }

    // Step 2: User submits the OTP to "upgrade" their session
    @PostMapping("/login")
    ResponseEntity<Void> validateOtt(@RequestParam String ott) {
        var auth = requireNonNull(SecurityContextHolder.getContext().getAuthentication());
        var ottToken = tokens.get(auth.getName());
        if (isNull(ottToken) || !ottToken.getTokenValue().equals(ott)) {
            throw new IllegalArgumentException();
        }
        List<String> authorities =
                Stream.of(
                                List.of(FactorGrantedAuthority.fromAuthority(FactorGrantedAuthority.OTT_AUTHORITY)),
                                auth.getAuthorities())
                        .flatMap(Collection::stream)
                        .map(GrantedAuthority::getAuthority)
                        .toList();
        String token =
                jwtEncoder
                        .encode(
                                JwtEncoderParameters.from(
                                        JwsHeader.with(SignatureAlgorithm.RS256).build(),
                                        JwtClaimsSet.builder()
                                                .subject(auth.getName())
                                                .claim(SCOPE, authorities)
                                                .expiresAt(Instant.now().plusSeconds(1000))
                                                .build()))
                        .getTokenValue();
        return ResponseEntity.noContent().header(AUTHORIZATION, "Bearer %s".formatted(token)).build();

    }
}