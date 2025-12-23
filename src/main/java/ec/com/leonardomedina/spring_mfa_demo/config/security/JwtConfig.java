package ec.com.leonardomedina.spring_mfa_demo.config.security;

import com.nimbusds.jose.Algorithm;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import java.io.IOException;
import java.security.KeyFactory;
import java.security.NoSuchAlgorithmException;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.io.Resource;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.oauth2.jwt.NimbusJwtEncoder;

@Configuration
public class JwtConfig {
  @Bean
  JwtDecoder jwtDecoder(@Value("${rsa.public-key}") Resource publicKeyResource)
      throws IOException, NoSuchAlgorithmException, InvalidKeySpecException {
    var publicKey = loadPublicKey(publicKeyResource);
    return NimbusJwtDecoder.withPublicKey(publicKey)
        .signatureAlgorithm(SignatureAlgorithm.RS256)
        .build();
  }

  @Bean
  JwtEncoder jwtEncoder(
      @Value("${rsa.public-key}") Resource publicKeyResource,
      @Value("${rsa.private-key}") Resource privateKeyResource)
      throws NoSuchAlgorithmException, InvalidKeySpecException, IOException {
    var publicKey = loadPublicKey(publicKeyResource);
    var privateKey = loadPrivateKey(privateKeyResource);

    var jwk = new RSAKey.Builder(publicKey)
            .algorithm(Algorithm.parse("RS256"))
            .privateKey(privateKey)
            .build();
    var jwkSource = new ImmutableJWKSet<>(new JWKSet(jwk));
    return new NimbusJwtEncoder(jwkSource);
  }

  private RSAPublicKey loadPublicKey(Resource resource)
      throws IOException, NoSuchAlgorithmException, InvalidKeySpecException {
    var decoded = getDecodedKeyContent(resource);
    return (RSAPublicKey)
        KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(decoded));
  }

  private RSAPrivateKey loadPrivateKey(Resource resource)
      throws IOException, NoSuchAlgorithmException, InvalidKeySpecException {
    var decoded = getDecodedKeyContent(resource);
    return (RSAPrivateKey)
        KeyFactory.getInstance("RSA").generatePrivate(new PKCS8EncodedKeySpec(decoded));
  }

  private byte[] getDecodedKeyContent(Resource resource) throws IOException {
    var keyAsString = new String(resource.getContentAsByteArray())
            .replaceAll("-----BEGIN (.*)-----", "")
            .replaceAll("-----END (.*)-----", "")
            .replaceAll("\\s", "");
    return Base64.getDecoder().decode(keyAsString);
  }
}