package ec.com.leonardomedina.spring_mfa_demo.Controller;

import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

@RestController
@RequestMapping("/user")
public class UserController {

  // This endpoint requires "MFA" factor as defined in SecurityConfig
  @GetMapping("/settings")
  ResponseEntity<Map<String, String>> getSettings() {
    return ResponseEntity.ok(Map.of("secret", "You have accessed the secure vault!"));
  }
}