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
import com.crapi.entity.User;
import com.crapi.entity.UserDetails;
import com.crapi.entity.VehicleDetails;
import com.crapi.enums.ERole;
import com.crapi.exception.EntityNotFoundException;
import com.crapi.repository.UserDetailsRepository;
import com.crapi.repository.UserRepository;
import com.crapi.service.VehicleService;
import com.crapi.utils.SMTPMailServer;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import org.junit.Test;
import org.junit.jupiter.api.Assertions;
import org.junit.runner.RunWith;
import org.mockito.ArgumentCaptor;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.Mockito;
import org.mockito.Spy;
import org.mockito.junit.MockitoJUnitRunner;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.crypto.password.PasswordEncoder;

@RunWith(MockitoJUnitRunner.class)
public class UserRegistrationServiceImplTest {

  @InjectMocks @Spy private UserRegistrationServiceImpl userRegistrationService;
  @Mock private PasswordEncoder encoder;
  @Mock private UserRepository userRepository;
  @Mock private UserDetailsRepository userDetailsRepository;
  @Mock private VehicleService vehicleService;
  @Mock private SMTPMailServer smtpMailServer;

  @Test
  public void provisionUserReturnsTheExistingAccount() {
    User user = getDummyUser();
    Mockito.when(userRepository.findByEmail("alice@example.test")).thenReturn(user);
    Assertions.assertSame(user, userRegistrationService.provisionUser(identity()));
    Mockito.verify(userRepository, Mockito.never()).save(Mockito.any(User.class));
    Mockito.verify(smtpMailServer, Mockito.never())
        .sendMail(Mockito.anyString(), Mockito.anyString(), Mockito.anyString());
  }

  @Test
  public void provisionUserCreatesAccountDetailsVehicleAndMail() {
    Mockito.when(userRepository.findByEmail("alice@example.test")).thenReturn(null);
    Mockito.when(userRepository.existsByNumber(Mockito.anyString())).thenReturn(false);
    Mockito.when(encoder.encode(Mockito.anyString())).thenReturn("EncodedString");
    Mockito.when(userRepository.save(Mockito.any(User.class))).thenAnswer(a -> a.getArgument(0));
    Mockito.when(vehicleService.createVehicle()).thenReturn(new VehicleDetails());

    User user = userRegistrationService.provisionUser(identity());

    Assertions.assertEquals("alice@example.test", user.getEmail());
    Assertions.assertEquals(ERole.ROLE_USER, user.getRole());
    Assertions.assertEquals(10, user.getNumber().length());
    ArgumentCaptor<UserDetails> details = ArgumentCaptor.forClass(UserDetails.class);
    Mockito.verify(userDetailsRepository).save(details.capture());
    Assertions.assertEquals("Alice", details.getValue().getName());
    Mockito.verify(smtpMailServer, Mockito.times(1))
        .sendMail(Mockito.eq("alice@example.test"), Mockito.anyString(), Mockito.anyString());
  }

  @Test
  public void provisionUserSkipsATakenPhoneNumber() {
    Mockito.when(userRepository.findByEmail(Mockito.anyString())).thenReturn(null);
    Mockito.when(userRepository.existsByNumber(Mockito.anyString())).thenReturn(true, false);
    Mockito.when(encoder.encode(Mockito.anyString())).thenReturn("EncodedString");
    Mockito.when(userRepository.save(Mockito.any(User.class))).thenAnswer(a -> a.getArgument(0));
    Mockito.when(vehicleService.createVehicle()).thenReturn(new VehicleDetails());
    userRegistrationService.provisionUser(identity());
    Mockito.verify(userRepository, Mockito.times(2)).existsByNumber(Mockito.anyString());
  }

  @Test(expected = EntityNotFoundException.class)
  public void provisionUserFailsWithoutVehicle() {
    Mockito.when(userRepository.findByEmail(Mockito.anyString())).thenReturn(null);
    Mockito.when(userRepository.existsByNumber(Mockito.anyString())).thenReturn(false);
    Mockito.when(encoder.encode(Mockito.anyString())).thenReturn("EncodedString");
    Mockito.when(userRepository.save(Mockito.any(User.class))).thenAnswer(a -> a.getArgument(0));
    Mockito.when(vehicleService.createVehicle()).thenReturn(null);
    userRegistrationService.provisionUser(identity());
  }

  private GatewayIdentity identity() {
    String json =
        "{\"sub\":\"0b6e1c7e-1111-4c5e-9a3b-2f3c4d5e6f70\",\"email\":\"Alice@example.test\","
            + "\"email_verified\":true,\"name\":\"Alice\",\"preferred_username\":\"alice\"}";
    MockHttpServletRequest request = new MockHttpServletRequest();
    request.addHeader(
        GatewayIdentity.HEADER,
        Base64.getEncoder().encodeToString(json.getBytes(StandardCharsets.UTF_8)));
    return GatewayIdentity.fromRequest(request);
  }

  private User getDummyUser() {
    User user = new User("alice@example.test", "9798789212", "Pass", ERole.ROLE_USER);
    user.setId(1l);
    return user;
  }
}
