/*
 * Licensed under the Apache License, Version 2.0 (the “License”);
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *         http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an “AS IS” BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package com.crapi.controller;

import com.crapi.config.GatewayIdentityFilter;
import com.crapi.constant.TestUsers;
import com.crapi.entity.User;
import com.crapi.entity.UserDetails;
import com.crapi.model.*;
import com.crapi.repository.UserDetailsRepository;
import com.crapi.repository.UserRepository;
import com.crapi.service.UserService;
import jakarta.servlet.http.HttpServletRequest;
import java.util.ArrayList;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

/**
 * Authentication is done by the gateway (POC: Kong + kong-oidc + Keycloak). The former crAPI routes
 * (login, signup, forget-password, check-otp, login-with-token, unlock, verify, jwks.json) are
 * removed: there is no crAPI token any more.
 */
@Slf4j
@CrossOrigin
@RestController
@RequestMapping("/identity/api/auth")
public class AuthController {
  @Autowired UserService userService;

  @Autowired GatewayIdentityFilter gatewayIdentityFilter;

  @Autowired UserRepository userRepository;

  @Autowired UserDetailsRepository userDetailsRepository;

  /**
   * User of the gateway session; creates the crAPI account on the first call. Never returns a
   * token: the browser only holds the gateway session cookie.
   *
   * @return name, email and role, or 401 without a gateway identity
   */
  @GetMapping("/session")
  public ResponseEntity<?> session(HttpServletRequest request) {
    String email = gatewayIdentityFilter.getUserFromRequest(request);
    User user = email != null ? userRepository.findByEmail(email) : null;
    if (user == null) {
      return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
          .body(new CRAPIResponse("No gateway identity", 401));
    }
    UserDetails details = userDetailsRepository.findByUser_id(user.getId());
    return ResponseEntity.ok(
        new SessionResponse(
            details != null ? details.getName() : "", user.getEmail(), user.getRole().toString()));
  }

  /** @return success or failure of password updation. */
  @PostMapping("/reset-test-users")
  public ResponseEntity<?> resetPassword() {
    ArrayList<SeedUser> userDetailList = new TestUsers().getUsers();
    for (SeedUser userDetails : userDetailList) {
      User resetUser =
          userService.updateUserPassword(userDetails.getPassword(), userDetails.getEmail());
      if (resetUser == null)
        return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR)
            .body(new CRAPIResponse("Internal Server Error", 500));
    }
    return ResponseEntity.status(HttpStatus.OK)
        .body(new CRAPIResponse("Test Users Password Resetted", 200));
  }
}
