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

package com.crapi.service.Impl;

import com.crapi.config.GatewayIdentity;
import com.crapi.constant.UserMessage;
import com.crapi.entity.*;
import com.crapi.enums.ERole;
import com.crapi.enums.EStatus;
import com.crapi.exception.EntityNotFoundException;
import com.crapi.model.*;
import com.crapi.repository.*;
import com.crapi.service.UserRegistrationService;
import com.crapi.service.VehicleService;
import com.crapi.utils.MailBody;
import com.crapi.utils.SMTPMailServer;
import jakarta.transaction.Transactional;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.UUID;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

@Service
@Slf4j
public class UserRegistrationServiceImpl implements UserRegistrationService {

  @Autowired UserRepository userRepository;

  @Autowired SMTPMailServer smtpMailServer;

  @Autowired UserDetailsRepository userDetailsRepository;

  @Autowired PasswordEncoder encoder;

  @Autowired VehicleService vehicleService;

  /**
   * @param name is signup user name which will set into user details
   * @param user Mapping user with user details
   * @return create user with default value and mapped with user.
   */
  public UserDetails createUserDetails(String name, User user) {
    UserDetails userDetails;
    try {
      userDetails = new UserDetails();
      userDetails.setName(name);
      userDetails.setUser(user);
      userDetails.setAvailable_credit(100.0);
      userDetails.setStatus(EStatus.ACTIVE.toString());
      return userDetails;
    } catch (Exception exception) {
      log.error("fail to create UserDetails  Message: %d", exception);
    }
    return null;
  }

  /**
   * Creates the crAPI account of a gateway (Keycloak) user on its first request, as the former
   * signup did: user ROLE_USER, user details, vehicle and welcome email (MailHog). The phone number
   * is derived from the Keycloak `sub`; the password is random and never used (there is no crAPI
   * login any more).
   *
   * @param identity identity set by the gateway
   * @return the crAPI user of this email, created when missing
   */
  @Transactional
  @Override
  public synchronized User provisionUser(GatewayIdentity identity) {
    User user = userRepository.findByEmail(identity.getEmail());
    if (user != null) {
      return user;
    }
    user =
        new User(
            identity.getEmail(),
            phoneNumber(identity.getSub()),
            encoder.encode(UUID.randomUUID().toString()),
            ERole.ROLE_USER);
    user = userRepository.save(user);
    log.info("User provisioned from the gateway identity, userId {}", user.getId());
    UserDetails userDetails = createUserDetails(identity.getName(), user);
    if (userDetails != null) {
      userDetailsRepository.save(userDetails);
    }
    VehicleDetails vehicleDetails = vehicleService.createVehicle();
    if (vehicleDetails == null) {
      throw new EntityNotFoundException(
          VehicleDetails.class, UserMessage.ERROR, identity.getName());
    }
    smtpMailServer.sendMail(
        user.getEmail(),
        MailBody.signupMailBody(vehicleDetails, identity.getName()),
        "Welcome to crAPI");
    return user;
  }

  /** 10 digits derived from the `sub`, the next free one on a collision. */
  private String phoneNumber(String sub) {
    long n;
    try {
      byte[] h = MessageDigest.getInstance("SHA-256").digest(sub.getBytes(StandardCharsets.UTF_8));
      n = Math.floorMod(ByteBuffer.wrap(h).getLong(), 9_000_000_000L);
    } catch (NoSuchAlgorithmException e) {
      n = Math.floorMod((long) sub.hashCode(), 9_000_000_000L);
    }
    for (int i = 0; i < 1000; i++) {
      String number = Long.toString(1_000_000_000L + Math.floorMod(n + i, 9_000_000_000L));
      if (!userRepository.existsByNumber(number)) {
        return number;
      }
    }
    throw new IllegalStateException("no free phone number");
  }
}
