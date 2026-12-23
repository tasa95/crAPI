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

import com.crapi.constant.UserMessage;
import com.crapi.entity.ChangeEmailRequest;
import com.crapi.entity.ChangePhoneRequest;
import com.crapi.entity.ProfileVideo;
import com.crapi.entity.User;
import com.crapi.entity.UserDetails;
import com.crapi.enums.ERole;
import com.crapi.exception.EntityNotFoundException;
import com.crapi.model.CRAPIResponse;
import com.crapi.model.ChangeEmailForm;
import com.crapi.model.ChangePhoneForm;
import com.crapi.model.DashboardResponse;
import com.crapi.model.LoginForm;
import com.crapi.repository.ChangeEmailRepository;
import com.crapi.repository.ChangePhoneRepository;
import com.crapi.repository.ProfileVideoRepository;
import com.crapi.repository.UserDetailsRepository;
import com.crapi.repository.UserRepository;
import com.crapi.service.VehicleService;
import com.crapi.utils.SMTPMailServer;
import org.apache.logging.log4j.core.Appender;
import org.apache.logging.log4j.core.LogEvent;
import org.junit.Test;
import org.junit.jupiter.api.Assertions;
import org.junit.runner.RunWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Captor;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.Mockito;
import org.mockito.Spy;
import org.mockito.junit.MockitoJUnitRunner;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.crypto.password.PasswordEncoder;

@RunWith(MockitoJUnitRunner.class)
public class UserServiceImplTest {

  private static final Logger logger = LoggerFactory.getLogger(UserServiceImplTest.class);

  @InjectMocks @Spy private UserServiceImpl userService;
  @Mock private PasswordEncoder encoder;
  @Mock private UserRepository userRepository;
  @Mock private UserDetailsRepository userDetailsRepository;
  @Mock private VehicleService vehicleService;
  @Mock private SMTPMailServer smtpMailServer;
  @Mock private ProfileVideoRepository profileVideoRepository;
  @Mock private ChangeEmailRepository changeEmailRepository;
  @Mock private ChangePhoneRepository changePhoneRepository;
  @Mock Appender appender;
  @Captor ArgumentCaptor<LogEvent> logCaptor;

  @Test
  public void resetPassword() {
    LoginForm loginForm = getDummyLoginForm();
    User user = new User("email@example.com", "9798789212", "Pass", ERole.ROLE_USER);
    CRAPIResponse crapiAPIResponse = new CRAPIResponse();
    crapiAPIResponse.setMessage(UserMessage.PASSWORD_GOT_RESET);
    crapiAPIResponse.setStatus(200);
    Mockito.doReturn(user).when(userService).getUserFromToken(Mockito.any());
    Mockito.when(encoder.encode(Mockito.anyString())).thenReturn("newPassword");
    Mockito.when(userRepository.saveAndFlush(Mockito.any())).thenReturn(user);
    Assertions.assertEquals(
        userService.resetPassword(loginForm, getMockHttpRequest()).getStatus(), 200);
  }

  @Test(expected = EntityNotFoundException.class)
  public void resetPasswordThrowsExceptionWhenUserNotFound() {
    LoginForm loginForm = getDummyLoginForm();
    User user = getDummyUser();
    CRAPIResponse crapiAPIResponse = new CRAPIResponse();
    crapiAPIResponse.setMessage(UserMessage.PASSWORD_GOT_RESET);
    crapiAPIResponse.setStatus(200);
    Mockito.doReturn(null).when(userService).getUserFromToken(Mockito.any());
    userService.resetPassword(loginForm, getMockHttpRequest());
  }

  @Test(expected = EntityNotFoundException.class)
  public void testGetUserFromTokenThrowsExceptionWhenUserNotFound() {
    // no X-Userinfo header: no identity
    userService.getUserFromToken(getMockHttpRequest());
  }

  @Test
  public void testGetUserFromToken() {
    User user = getDummyUser();
    Mockito.when(userRepository.findByEmail(user.getEmail())).thenReturn(user);
    Assertions.assertEquals(userService.getUserFromToken(gatewayRequest(user.getEmail())), user);
  }

  @Test(expected = EntityNotFoundException.class)
  public void testGetUserFromTokenThrowsWhenNoCrapiAccount() {
    Mockito.when(userRepository.findByEmail(Mockito.any())).thenReturn(null);
    userService.getUserFromToken(gatewayRequest("nobody@example.com"));
  }

  @Test
  public void testUpdateUserPassword() {
    User user = getDummyUser();
    String samplePassword = "samplePassword";
    Mockito.when(userRepository.findByEmail(user.getEmail())).thenReturn(user);
    Mockito.when(userRepository.saveAndFlush(Mockito.any())).thenReturn(user);
    userService.updateUserPassword(samplePassword, getDummyUser().getEmail());
    Assertions.assertEquals(user.getPassword(), encoder.encode(samplePassword));
    Mockito.verify(userRepository, Mockito.times(1)).saveAndFlush(Mockito.any());
    Mockito.verify(userRepository, Mockito.times(1)).findByEmail(user.getEmail());
  }

  @Test
  public void getUserByRequestTokenRequestSuccessFull() {
    User user = getDummyUser();
    UserDetails userDetails = getDummyUserDetails();
    ProfileVideo profileVideo = getDummyProfileVideo();
    Mockito.doReturn(user).when(userService).getUserFromTokenWithoutValidation(Mockito.any());
    userDetailsRepository.findByUser_id(user.getId());
    Mockito.when(userDetailsRepository.findByUser_id(Mockito.anyLong())).thenReturn(userDetails);
    Mockito.when(profileVideoRepository.findByUser_id(Mockito.anyLong()))
        .thenReturn(getDummyProfileVideo());
    DashboardResponse dashboardResponse = userService.getUserByRequestToken(getMockHttpRequest());
    Assertions.assertNotNull(dashboardResponse);
    Assertions.assertNotNull(dashboardResponse.getPicture_url());
    Assertions.assertNotNull(dashboardResponse.getVideo_name());
    Assertions.assertEquals(dashboardResponse.getVideo_id(), profileVideo.getId());
  }

  @Test
  public void getUserByRequestTokenRequestSuccessFullWhenUserDetailsNull() {
    User user = getDummyUser();
    ProfileVideo profileVideo = getDummyProfileVideo();
    Mockito.doReturn(user).when(userService).getUserFromTokenWithoutValidation(Mockito.any());
    userDetailsRepository.findByUser_id(user.getId());
    Mockito.when(userDetailsRepository.findByUser_id(Mockito.anyLong())).thenReturn(null);
    Mockito.when(profileVideoRepository.findByUser_id(Mockito.anyLong()))
        .thenReturn(getDummyProfileVideo());
    DashboardResponse dashboardResponse = userService.getUserByRequestToken(getMockHttpRequest());
    Assertions.assertNotNull(dashboardResponse);
    Assertions.assertNull(dashboardResponse.getPicture_url());
    Assertions.assertNotNull(dashboardResponse.getVideo_url());
    Assertions.assertNotNull(dashboardResponse.getVideo_name());
    Assertions.assertEquals(dashboardResponse.getVideo_id(), profileVideo.getId());
  }

  @Test
  public void getUserByRequestTokenRequestSuccessFullWhenProfileVideoNull() {
    User user = getDummyUser();
    UserDetails userDetails = getDummyUserDetails();
    Mockito.doReturn(user).when(userService).getUserFromTokenWithoutValidation(Mockito.any());
    userDetailsRepository.findByUser_id(user.getId());
    Mockito.when(userDetailsRepository.findByUser_id(Mockito.anyLong())).thenReturn(userDetails);
    Mockito.when(profileVideoRepository.findByUser_id(Mockito.anyLong())).thenReturn(null);
    DashboardResponse dashboardResponse = userService.getUserByRequestToken(getMockHttpRequest());
    Assertions.assertNotNull(dashboardResponse);
    Assertions.assertNotNull(dashboardResponse.getPicture_url());
    Assertions.assertNull(dashboardResponse.getVideo_url());
    Assertions.assertNull(dashboardResponse.getVideo_name());
  }

  @Test
  public void changeEmailRequestNewEmailAlreadyExists() {
    ChangeEmailForm changeEmailForm = getDummyChangeEmailForm();
    String expectedMessage = UserMessage.EMAIL_ALREADY_REGISTERED + changeEmailForm.getNew_email();
    Mockito.when(userRepository.existsByEmail(Mockito.anyString())).thenReturn(true);
    CRAPIResponse crapiAPIResponse =
        userService.changeEmailRequest(getMockHttpRequest(), changeEmailForm);
    Assertions.assertEquals(expectedMessage, crapiAPIResponse.getMessage());
    Assertions.assertEquals(HttpStatus.FORBIDDEN.value(), crapiAPIResponse.getStatus());
  }

  @Test
  public void changeEmailRequestOldEmailDoesNotExists() {
    ChangeEmailForm changeEmailForm = getDummyChangeEmailForm();
    String expectedMessage = UserMessage.EMAIL_NOT_REGISTERED + changeEmailForm.getOld_email();
    Mockito.when(userRepository.existsByEmail(changeEmailForm.getNew_email())).thenReturn(false);
    Mockito.when(userRepository.existsByEmail(changeEmailForm.getOld_email())).thenReturn(false);
    CRAPIResponse crapiAPIResponse =
        userService.changeEmailRequest(getMockHttpRequest(), changeEmailForm);
    Assertions.assertEquals(expectedMessage, crapiAPIResponse.getMessage());
    Assertions.assertEquals(HttpStatus.NOT_FOUND.value(), crapiAPIResponse.getStatus());
  }

  @Test
  public void changeEmailRequestSuccess() {
    ChangeEmailForm changeEmailForm = getDummyChangeEmailForm();
    User user = getDummyUser();
    String expectedMessage = UserMessage.CHANGE_EMAIL_MESSAGE + changeEmailForm.getNew_email();
    ChangeEmailRequest changeEmailRequest = getDummyChangeEmailRequest();
    Mockito.when(userRepository.existsByEmail(changeEmailForm.getNew_email())).thenReturn(false);
    Mockito.when(userRepository.existsByEmail(changeEmailForm.getOld_email())).thenReturn(true);
    Mockito.doReturn(user).when(userService).getUserFromToken(Mockito.any());
    Mockito.doReturn(changeEmailRequest).when(changeEmailRepository).save(Mockito.any());
    Mockito.when(changeEmailRepository.findByUser(user)).thenReturn(changeEmailRequest);
    Mockito.doNothing()
        .when(smtpMailServer)
        .sendMail(Mockito.anyString(), Mockito.anyString(), Mockito.anyString());

    CRAPIResponse crapiAPIResponse =
        userService.changeEmailRequest(getMockHttpRequest(), changeEmailForm);

    Mockito.verify(smtpMailServer, Mockito.times(1))
        .sendMail(Mockito.anyString(), Mockito.anyString(), Mockito.anyString());
    Assertions.assertEquals(expectedMessage, crapiAPIResponse.getMessage());
    Assertions.assertEquals(HttpStatus.OK.value(), crapiAPIResponse.getStatus());
  }

  @Test
  public void changeEmailRequestSuccessWhenChangeEmailRequestNull() {
    ChangeEmailForm changeEmailForm = getDummyChangeEmailForm();
    User user = getDummyUser();
    String expectedMessage = UserMessage.CHANGE_EMAIL_MESSAGE + changeEmailForm.getNew_email();
    ChangeEmailRequest changeEmailRequest = getDummyChangeEmailRequest();
    Mockito.when(userRepository.existsByEmail(changeEmailForm.getNew_email())).thenReturn(false);
    Mockito.when(userRepository.existsByEmail(changeEmailForm.getOld_email())).thenReturn(true);
    Mockito.doReturn(user).when(userService).getUserFromToken(Mockito.any());
    Mockito.doReturn(changeEmailRequest).when(changeEmailRepository).save(Mockito.any());
    Mockito.when(changeEmailRepository.findByUser(user)).thenReturn(null);
    Mockito.doNothing()
        .when(smtpMailServer)
        .sendMail(Mockito.anyString(), Mockito.anyString(), Mockito.anyString());

    CRAPIResponse crapiAPIResponse =
        userService.changeEmailRequest(getMockHttpRequest(), changeEmailForm);

    Mockito.verify(smtpMailServer, Mockito.times(1))
        .sendMail(Mockito.anyString(), Mockito.anyString(), Mockito.anyString());
    Assertions.assertEquals(expectedMessage, crapiAPIResponse.getMessage());
    Assertions.assertEquals(HttpStatus.OK.value(), crapiAPIResponse.getStatus());
  }

  /* @Test
  public void verifyEmailTokenSuccessFull() {
      ChangeEmailRequest changeEmailRequest = getDummyChangeEmailRequest();
      User user = getDummyUser();
      String expectedMessage = UserMessage.EMAIL_CHANGE_SUCCESSFUL;
      ChangeEmailForm changeEmailForm = getDummyChangeEmailForm();
      changeEmailForm.setNew_email(changeEmailForm.getNew_email());
      changeEmailForm.setOld_email("user@email.com");
      Mockito.when(changeEmailRepository.findByEmailToken(Mockito.anyString()))
              .thenReturn(changeEmailRequest);
      Mockito.doReturn(user).when(userRepository).save(Mockito.any(User.class));
      Mockito.doReturn(user).when(userService).getUserFromToken(Mockito.any());
      CRAPIResponse crapiAPIResponse = userService.verifyEmailToken(getMockHttpRequest(), changeEmailForm);
      Assertions.assertEquals(expectedMessage, crapiAPIResponse.getMessage());
      Assertions.assertEquals(HttpStatus.OK.value(), crapiAPIResponse.getStatus());
  }*/

  @Test
  public void verifyEmailTokenFailWhenChangeEmailRequestIsNull() {
    User user = getDummyUser();
    String expectedMessage = UserMessage.INVALID_EMAIL_TOKEN;
    ChangeEmailForm changeEmailForm = getDummyChangeEmailForm();
    changeEmailForm.setNew_email(changeEmailForm.getNew_email());
    Mockito.when(changeEmailRepository.findByEmailToken(Mockito.anyString())).thenReturn(null);
    Mockito.doReturn(user).when(userService).getUserFromToken(Mockito.any());
    CRAPIResponse crapiAPIResponse =
        userService.verifyEmailToken(getMockHttpRequest(), changeEmailForm);
    Assertions.assertEquals(expectedMessage, crapiAPIResponse.getMessage());
    Assertions.assertEquals(HttpStatus.INTERNAL_SERVER_ERROR.value(), crapiAPIResponse.getStatus());
  }

  @Test
  public void verifyEmailTokenFailWhenChangeEmailFormEmailNotEqualChangeEmailRequestEmail() {
    ChangeEmailRequest changeEmailRequest = getDummyChangeEmailRequest();
    User user = getDummyUser();
    String expectedMessage = UserMessage.OLD_MAIL_DOES_NOT_BELONG;
    ChangeEmailForm changeEmailForm = getDummyChangeEmailForm();
    changeEmailForm.setNew_email("dummy" + changeEmailForm.getNew_email());
    Mockito.when(changeEmailRepository.findByEmailToken(Mockito.anyString()))
        .thenReturn(changeEmailRequest);
    Mockito.doReturn(user).when(userService).getUserFromToken(Mockito.any());
    CRAPIResponse crapiAPIResponse =
        userService.verifyEmailToken(getMockHttpRequest(), changeEmailForm);
    Assertions.assertEquals(expectedMessage, crapiAPIResponse.getMessage());
    Assertions.assertEquals(HttpStatus.INTERNAL_SERVER_ERROR.value(), crapiAPIResponse.getStatus());
  }

  @Test
  public void verifyEmailTokenFailWhenChangeEmailRequestEmailNotEqualUserEmail() {
    ChangeEmailRequest changeEmailRequest = getDummyChangeEmailRequest();
    User user = getDummyUser();
    user.setEmail("notequal@email.com");
    String expectedMessage = UserMessage.OLD_MAIL_DOES_NOT_BELONG;
    ChangeEmailForm changeEmailForm = getDummyChangeEmailForm();
    changeEmailForm.setNew_email(changeEmailForm.getNew_email());
    Mockito.when(changeEmailRepository.findByEmailToken(Mockito.anyString()))
        .thenReturn(changeEmailRequest);
    Mockito.doReturn(user).when(userService).getUserFromToken(Mockito.any());
    CRAPIResponse crapiAPIResponse =
        userService.verifyEmailToken(getMockHttpRequest(), changeEmailForm);
    Assertions.assertEquals(expectedMessage, crapiAPIResponse.getMessage());
    Assertions.assertEquals(HttpStatus.INTERNAL_SERVER_ERROR.value(), crapiAPIResponse.getStatus());
  }

  @Test
  public void changePhoneRequestSuccess() {
    ChangePhoneForm changePhoneForm = getDummyChangePhoneForm();
    User user = getDummyUser();
    String expectedMessage = UserMessage.CHANGE_PHONE_MESSAGE + changePhoneForm.getNew_number();
    ChangePhoneRequest changePhoneRequest = getDummyChangePhoneRequest();
    Mockito.when(userRepository.existsByNumber(changePhoneForm.getNew_number())).thenReturn(false);
    Mockito.when(userRepository.existsByNumber(changePhoneForm.getOld_number())).thenReturn(true);
    Mockito.doReturn(user).when(userService).getUserFromToken(Mockito.any());
    Mockito.doReturn(changePhoneRequest).when(changePhoneRepository).save(Mockito.any());
    Mockito.when(changePhoneRepository.findByUser(user)).thenReturn(changePhoneRequest);
    Mockito.doNothing()
        .when(smtpMailServer)
        .sendMail(Mockito.anyString(), Mockito.anyString(), Mockito.anyString());

    CRAPIResponse crapiResponse =
        userService.changePhoneRequest(getMockHttpRequest(), changePhoneForm);
    Mockito.verify(smtpMailServer, Mockito.times(1))
        .sendMail(Mockito.anyString(), Mockito.anyString(), Mockito.anyString());
    Assertions.assertEquals(expectedMessage, crapiResponse.getMessage());
    Assertions.assertEquals(HttpStatus.OK.value(), crapiResponse.getStatus());
  }

  @Test
  public void changePhoneRequestOldPhoneDoesNotExists() {
    ChangePhoneForm changePhoneForm = getDummyChangePhoneForm();
    String expectedMessage = UserMessage.NUMBER_NOT_REGISTERED + changePhoneForm.getOld_number();
    Mockito.when(userRepository.existsByNumber(changePhoneForm.getOld_number())).thenReturn(false);
    CRAPIResponse crapiResponse =
        userService.changePhoneRequest(getMockHttpRequest(), changePhoneForm);
    Assertions.assertEquals(expectedMessage, crapiResponse.getMessage());
    Assertions.assertEquals(HttpStatus.NOT_FOUND.value(), crapiResponse.getStatus());
  }

  @Test
  public void changePhoneRequestNewPhoneAlreadyExists() {
    ChangePhoneForm changePhoneForm = getDummyChangePhoneForm();
    String expectedMessage =
        UserMessage.NUMBER_ALREADY_REGISTERED + changePhoneForm.getNew_number();
    Mockito.when(userRepository.existsByNumber(changePhoneForm.getNew_number())).thenReturn(true);
    CRAPIResponse crapiResponse =
        userService.changePhoneRequest(getMockHttpRequest(), changePhoneForm);
    Assertions.assertEquals(expectedMessage, crapiResponse.getMessage());
    Assertions.assertEquals(HttpStatus.FORBIDDEN.value(), crapiResponse.getStatus());
  }

  @Test
  public void verifyPhoneOTPSuccessful() {
    ChangePhoneRequest changePhoneRequest = getDummyChangePhoneRequest();
    User user = getDummyUser();
    user.setNumber(changePhoneRequest.getOldPhone());
    String expectedMessage = UserMessage.NUMBER_CHANGE_SUCCESSFUL;
    ChangePhoneForm changePhoneForm = getDummyChangePhoneForm();
    Mockito.when(changePhoneRepository.findByUser(Mockito.any())).thenReturn(changePhoneRequest);
    Mockito.doReturn(user).when(userService).getUserFromToken(Mockito.any());
    CRAPIResponse crapiResponse = userService.verifyPhoneOTP(getMockHttpRequest(), changePhoneForm);
    Assertions.assertEquals(expectedMessage, crapiResponse.getMessage());
    Assertions.assertEquals(HttpStatus.OK.value(), crapiResponse.getStatus());
  }

  @Test
  public void verifyOTPFailWhenChangePhoneRequestIsNull() {
    User user = getDummyUser();
    String expectedMessage = UserMessage.INVALID_CHANGE_REQUEST;
    ChangePhoneForm changePhoneForm = getDummyChangePhoneForm();
    Mockito.doReturn(user).when(userService).getUserFromToken(Mockito.any());
    Mockito.when(changePhoneRepository.findByUser(user)).thenReturn(null);
    CRAPIResponse crapiResponse = userService.verifyPhoneOTP(getMockHttpRequest(), changePhoneForm);
    Assertions.assertEquals(expectedMessage, crapiResponse.getMessage());
    Assertions.assertEquals(HttpStatus.BAD_REQUEST.value(), crapiResponse.getStatus());
  }

  @Test
  public void verifyOTPFailWhenOTPIsNull() {
    ChangePhoneRequest changePhoneRequest = getDummyChangePhoneRequest();
    User user = getDummyUser();
    String expectedMessage = UserMessage.INVALID_OTP;
    ChangePhoneForm changePhoneForm = getDummyChangePhoneForm();
    changePhoneForm.setOtp(null);
    Mockito.doReturn(user).when(userService).getUserFromToken(Mockito.any());
    Mockito.when(changePhoneRepository.findByUser(user)).thenReturn(changePhoneRequest);
    CRAPIResponse crapiResponse = userService.verifyPhoneOTP(getMockHttpRequest(), changePhoneForm);
    Assertions.assertEquals(expectedMessage, crapiResponse.getMessage());
    Assertions.assertEquals(HttpStatus.BAD_REQUEST.value(), crapiResponse.getStatus());
  }

  @Test
  public void verifyOTPFailWhenOTPNotMatch() {
    ChangePhoneRequest changePhoneRequest = getDummyChangePhoneRequest();
    User user = getDummyUser();
    String expectedMessage = UserMessage.INVALID_OTP;
    ChangePhoneForm changePhoneForm = getDummyChangePhoneForm();
    changePhoneForm.setOtp("4321");
    Mockito.doReturn(user).when(userService).getUserFromToken(Mockito.any());
    Mockito.when(changePhoneRepository.findByUser(user)).thenReturn(changePhoneRequest);
    CRAPIResponse crapiResponse = userService.verifyPhoneOTP(getMockHttpRequest(), changePhoneForm);
    Assertions.assertEquals(expectedMessage, crapiResponse.getMessage());
    Assertions.assertEquals(HttpStatus.BAD_REQUEST.value(), crapiResponse.getStatus());
  }

  @Test
  public void verifyOTPFailWhenOldNumberNotMatch() {
    ChangePhoneRequest changePhoneRequest = getDummyChangePhoneRequest();
    User user = getDummyUser();
    String expectedMessage = UserMessage.OLD_NUMBER_DOES_NOT_BELONG;
    ChangePhoneForm changePhoneForm = getDummyChangePhoneForm();
    changePhoneForm.setOld_number("1");
    Mockito.doReturn(user).when(userService).getUserFromToken(Mockito.any());
    Mockito.when(changePhoneRepository.findByUser(user)).thenReturn(changePhoneRequest);
    CRAPIResponse crapiResponse = userService.verifyPhoneOTP(getMockHttpRequest(), changePhoneForm);
    Assertions.assertEquals(expectedMessage, crapiResponse.getMessage());
    Assertions.assertEquals(HttpStatus.FORBIDDEN.value(), crapiResponse.getStatus());
  }

  @Test
  public void verifyOTPFailWhenNewNumberNotMatch() {
    ChangePhoneRequest changePhoneRequest = getDummyChangePhoneRequest();
    User user = getDummyUser();
    user.setNumber(changePhoneRequest.getOldPhone());
    String expectedMessage = UserMessage.NEW_NUMBER_DOES_NOT_BELONG;
    ChangePhoneForm changePhoneForm = getDummyChangePhoneForm();
    changePhoneForm.setNew_number("1");
    Mockito.doReturn(user).when(userService).getUserFromToken(Mockito.any());
    Mockito.when(changePhoneRepository.findByUser(user)).thenReturn(changePhoneRequest);
    CRAPIResponse crapiResponse = userService.verifyPhoneOTP(getMockHttpRequest(), changePhoneForm);
    Assertions.assertEquals(expectedMessage, crapiResponse.getMessage());
    Assertions.assertEquals(HttpStatus.FORBIDDEN.value(), crapiResponse.getStatus());
  }

  private ChangeEmailRequest getDummyChangeEmailRequest() {
    ChangeEmailRequest changeEmailRequest = new ChangeEmailRequest();
    changeEmailRequest.setEmailToken("dummy token");
    changeEmailRequest.setNewEmail("new@email.com");
    changeEmailRequest.setOldEmail("old@email.com");
    changeEmailRequest.setStatus("DUMMY");
    changeEmailRequest.setUser(getDummyUser());
    changeEmailRequest.setId(1l);
    return changeEmailRequest;
  }

  private ChangeEmailForm getDummyChangeEmailForm() {
    ChangeEmailForm changeEmailForm = new ChangeEmailForm();
    changeEmailForm.setToken("dummyToken");
    changeEmailForm.setNew_email("new@email.com");
    changeEmailForm.setOld_email("old@email.com");
    return changeEmailForm;
  }

  private ProfileVideo getDummyProfileVideo() {
    ProfileVideo profileVideo = new ProfileVideo();
    profileVideo.setVideo_name("New Video");
    profileVideo.setConversion_params("Dummy Conversion Params");
    profileVideo.setUser(getDummyUser());
    profileVideo.setId(1l);
    profileVideo.setVideo(new byte[] {1, 0, 1});
    return profileVideo;
  }

  private UserDetails getDummyUserDetails() {
    UserDetails userDetails = new UserDetails();
    userDetails.setUser(getDummyUser());
    userDetails.setAvailable_credit(200.89);
    userDetails.setName("User1 Details");
    userDetails.setPicture(new byte[] {0, 1, 0});
    return userDetails;
  }

  private User getDummyUser() {
    User user = new User("email@example.com", "9798789212", "Pass", ERole.ROLE_USER);
    user.setId(1l);
    return user;
  }

  private LoginForm getDummyLoginForm() {
    LoginForm loginForm = new LoginForm();
    loginForm.setPassword("password");
    loginForm.setNumber("9798789212");
    loginForm.setEmail("email@example.com");
    return loginForm;
  }

  private LoginForm getDummyLoginFormByEmail(String email) {
    LoginForm loginForm = new LoginForm();
    loginForm.setPassword("password");
    loginForm.setNumber("9798789212");
    loginForm.setEmail(email);
    return loginForm;
  }

  private LoginForm getDummyLoginFormWithoutPassword() {
    LoginForm loginForm = new LoginForm();
    loginForm.setPassword("password");
    loginForm.setNumber("9798789212");
    loginForm.setEmail("email@example.com");
    return loginForm;
  }

  /** Request carrying the identity the gateway sets (X-Userinfo). */
  private MockHttpServletRequest gatewayRequest(String email) {
    String json = "{\"sub\":\"s1\",\"email\":\"" + email + "\",\"email_verified\":true}";
    MockHttpServletRequest request = new MockHttpServletRequest();
    request.addHeader(
        "X-Userinfo",
        java.util.Base64.getEncoder()
            .encodeToString(json.getBytes(java.nio.charset.StandardCharsets.UTF_8)));
    return request;
  }

  private MockHttpServletRequest getMockHttpRequest() {
    return new MockHttpServletRequest();
  }

  private ChangePhoneForm getDummyChangePhoneForm() {
    ChangePhoneForm changePhoneForm = new ChangePhoneForm();
    changePhoneForm.setOtp("1234");
    changePhoneForm.setNew_number("12345679");
    changePhoneForm.setOld_number("12345678");
    return changePhoneForm;
  }

  private ChangePhoneRequest getDummyChangePhoneRequest() {
    ChangePhoneRequest changePhoneRequest = new ChangePhoneRequest();
    changePhoneRequest.setOldPhone("12345678");
    changePhoneRequest.setNewPhone("12345679");
    changePhoneRequest.setOtp("1234");
    changePhoneRequest.setStatus("DUMMY");
    changePhoneRequest.setUser(getDummyUser());
    changePhoneRequest.setId(1l);
    return changePhoneRequest;
  }
}
