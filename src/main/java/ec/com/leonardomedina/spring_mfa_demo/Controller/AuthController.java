package ec.com.leonardomedina.spring_mfa_demo.Controller;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.JwsHeader;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtEncoderParameters;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@Slf4j
@RestController
@RequiredArgsConstructor
public class AuthController {
    private final AuthenticationManager authenticationManager;
    private final JwtEncoder jwtEncoder;

    @PostMapping(value = "/login")
    ResponseEntity<Void> login(@RequestParam String username, @RequestParam String password) {
        // 1. Authenticate user
        var authRequest = new UsernamePasswordAuthenticationToken(username, password);
        var auth = authenticationManager.authenticate(authRequest);

        // 2. Create JWT with claims
        String token = jwtEncoder.encode(JwtEncoderParameters.from(
                JwsHeader.with(SignatureAlgorithm.RS256).build(),
                JwtClaimsSet.builder()
                        .subject(auth.getName())
                        .claim("scope", auth.getAuthorities().stream().map(GrantedAuthority::getAuthority).toList()) // Includes ROLE_USER
                        .build()
        )).getTokenValue();

        // 3. Return Token
        return ResponseEntity.noContent().header("Authorization", "Bearer " + token).build();
    }
}

