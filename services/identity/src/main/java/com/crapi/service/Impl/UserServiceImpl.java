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

import static org.apache.logging.log4j.LogManager.setFactory;

import com.crapi.config.GatewayIdentity;
import com.crapi.constant.UserMessage;
import com.crapi.entity.*;
import com.crapi.exception.EntityNotFoundException;
import com.crapi.model.*;
import com.crapi.repository.*;
import com.crapi.service.UserService;
import com.crapi.utils.EmailTokenGenerator;
import com.crapi.utils.MailBody;
import com.crapi.utils.OTPGenerator;
import com.crapi.utils.SMTPMailServer;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.transaction.Transactional;
import lombok.extern.slf4j.Slf4j;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.core.impl.Log4jContextFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

@Service
@Slf4j
public class UserServiceImpl implements UserService {
  static final Log4jContextFactory log4jContextFactory = new Log4jContextFactory();
  private static org.apache.logging.log4j.Logger LOG4J_LOGGER;

  @Autowired ChangeEmailRepository changeEmailRepository;

  @Autowired UserRepository userRepository;

  @Autowired SMTPMailServer smtpMailServer;

  @Autowired ProfileVideoRepository profileVideoRepository;

  @Autowired UserDetailsRepository userDetailsRepository;

  @Autowired PasswordEncoder encoder;

  @Autowired ChangePhoneRepository changePhoneRepository;

  public UserServiceImpl() {
    setFactory(log4jContextFactory);
    LOG4J_LOGGER = LogManager.getLogger(UserService.class);
  }

  /**
   * @param password update password in database
   * @param email by email user details and update password
   */
  @Transactional
  @Override
  public User updateUserPassword(String password, String email) {
    User user = userRepository.findByEmail(email);
    if (user != null) {
      user.setPassword(encoder.encode(password));
      userRepository.saveAndFlush(user);
    }
    return user;
  }

  /**
   * @param loginForm Contains user email, password and number
   * @param request getting jwt token for user from request header
   * @return boolean for user reset password
   */
  @Transactional
  @Override
  public CRAPIResponse resetPassword(LoginForm loginForm, HttpServletRequest request) {
    User user = getUserFromToken(request);
    if (user != null) {
      user.setPassword(encoder.encode(loginForm.getPassword()));
      userRepository.saveAndFlush(user);
      return new CRAPIResponse(UserMessage.PASSWORD_GOT_RESET, 200);
    }
    throw new EntityNotFoundException(User.class, UserMessage.ERROR, loginForm.getEmail());
  }

  /**
   * @param request getting jwt token for user from request header
   * @return user object with profile video and user related data for dashboard api
   */
  @Override
  @Transactional
  public DashboardResponse getUserByRequestToken(HttpServletRequest request) {
    User user;
    UserDetails userDetails;
    DashboardResponse dashboardResponse;
    ProfileVideo profileVideo;
    try {
      // Invalid Signature vulnerability
      // Not Checking the validity of the token for this request
      user = getUserFromTokenWithoutValidation(request);
      userDetails = userDetailsRepository.findByUser_id(user.getId());
      profileVideo = profileVideoRepository.findByUser_id(user.getId());
      dashboardResponse =
          new DashboardResponse(
              user.getId(),
              (userDetails != null ? userDetails.getName() : ""),
              user.getEmail(),
              user.getNumber(),
              user.getRole().toString(),
              userDetails != null ? userDetails.getAvailable_credit() : 0.0);
      if (userDetails != null && userDetails.getPicture() != null)
        dashboardResponse.setPicture_url(userDetails.getPhotoBase64());
      if (profileVideo != null && profileVideo.getVideo() != null) {
        dashboardResponse.setVideo_name(profileVideo.getVideo_name());
        dashboardResponse.setVideo_url(profileVideo.getVideoBase64());
        dashboardResponse.setVideo_id(profileVideo.getId());
      }
      return dashboardResponse;
    } catch (Exception exception) {
      log.error("fail to load user by email:  -> Message: %d", exception);
      return null;
    }
  }

  /**
   * @param changeEmailForm contains old email and new email, api will send change email token to
   *     new email address.
   * @return send email to new email with random generated token.
   */
  @Transactional
  @Override
  public CRAPIResponse changeEmailRequest(
      HttpServletRequest request, ChangeEmailForm changeEmailForm) {
    String token;
    User user;
    ChangeEmailRequest changeEmailRequest;
    // Checking new email in user login table if it is already registered then not allowing that
    // email
    if (userRepository.existsByEmail(changeEmailForm.getNew_email())) {
      return new CRAPIResponse(
          UserMessage.EMAIL_ALREADY_REGISTERED + changeEmailForm.getNew_email(), 403);
    }
    // Checking old email either it's registered or not.
    if (!userRepository.existsByEmail(changeEmailForm.getOld_email())) {
      return new CRAPIResponse(
          UserMessage.EMAIL_NOT_REGISTERED + changeEmailForm.getOld_email(), 404);
    }
    token = EmailTokenGenerator.generateRandom(10);
    user = getUserFromToken(request);
    // fetching ChangeEmail Data for user
    changeEmailRequest = changeEmailRepository.findByUser(user);
    if (changeEmailRequest == null) {
      // Creating new object if changeEmail data for user is not in database
      changeEmailRequest =
          new ChangeEmailRequest(
              changeEmailForm.getNew_email(), changeEmailForm.getOld_email(), token, user);
    } else {
      // updating the existing changeEmail data for user
      changeEmailRequest.setEmailToken(token);
      changeEmailRequest.setNewEmail(changeEmailForm.getNew_email());
      changeEmailRequest.setOldEmail(changeEmailForm.getOld_email());
    }
    changeEmailForm.setToken(token);
    changeEmailRepository.save(changeEmailRequest);
    smtpMailServer.sendMail(
        changeEmailForm.getNew_email(),
        MailBody.changeMailBody(changeEmailForm),
        "crAPI: Change Email Token");
    return new CRAPIResponse(
        UserMessage.CHANGE_EMAIL_MESSAGE + changeEmailForm.getNew_email(), 200);
  }

  /**
   * @param request getting jwt token for user from request header
   * @param changeEmailForm contains old email and new email, with token, this function will verify
   *     email and token
   * @return its check user token and verify with email token if user verify then correct then we
   *     will update email for user.
   */
  @Transactional
  @Override
  public CRAPIResponse verifyEmailToken(
      HttpServletRequest request, ChangeEmailForm changeEmailForm) {
    ChangeEmailRequest changeEmailRequest;
    User user;
    changeEmailRequest = changeEmailRepository.findByEmailToken(changeEmailForm.getToken());
    user = getUserFromToken(request);
    if (changeEmailRequest != null) {
      if (user.getEmail().equalsIgnoreCase(changeEmailRequest.getOldEmail())) {
        if (changeEmailRequest.getNewEmail().equalsIgnoreCase(changeEmailForm.getNew_email())) {
          user.setEmail(changeEmailRequest.getNewEmail());
          user.setJwtToken("");
          userRepository.save(user);
          return new CRAPIResponse(UserMessage.EMAIL_CHANGE_SUCCESSFUL, 200);
        } else {
          return new CRAPIResponse(UserMessage.NEW_MAIL_DOES_NOT_BELONG, 500);
        }
      } else {
        return new CRAPIResponse(UserMessage.OLD_MAIL_DOES_NOT_BELONG, 500);
      }
    }
    return new CRAPIResponse(UserMessage.INVALID_EMAIL_TOKEN, 500);
  }

  /**
   * The name is kept from crAPI; there is no token any more: the user comes from the identity set
   * by the gateway (X-Userinfo, see GatewayIdentity).
   *
   * @param request request holding the gateway identity
   * @return User object, throw entity not found if user not found.
   */
  @Transactional
  @Override
  public User getUserFromToken(HttpServletRequest request) {
    // The account was created by GatewayIdentityFilter, which runs before every controller.
    GatewayIdentity identity = GatewayIdentity.fromRequest(request);
    String username = identity != null ? identity.getEmail() : null;
    User user = username != null ? userRepository.findByEmail(username) : null;
    if (user != null) {
      return user;
    }
    log.error("User not found with email: {}", username);
    throw new EntityNotFoundException(User.class, "userEmail", username);
  }

  /** Same as getUserFromToken: without a token there is no signature to skip any more. */
  @Transactional
  @Override
  public User getUserFromTokenWithoutValidation(HttpServletRequest request) {
    return getUserFromToken(request);
  }

  public boolean isLog4jEnabled() {
    return String.valueOf(System.getenv("ENABLE_LOG4J")).equals("true");
  }

  /**
   * @param lockAccountForm contains user email , which allow admin to lock the user account
   * @return success or failure of account lock
   */
  @Transactional
  @Override
  public CRAPIResponse lockAccount(HttpServletRequest request, LockAccountForm lockAccountForm) {

    String email = lockAccountForm.getEmail();
    try {
      User user = userRepository.findByEmail(email);
      if (user != null) {
        user.setCode(OTPGenerator.generateRandom(8));
        userRepository.save(user);
        return new CRAPIResponse(UserMessage.ACCOUNT_LOCK_MESSAGE, HttpStatus.OK.value());
      } else {
        return new CRAPIResponse(UserMessage.EMAIL_NOT_REGISTERED, HttpStatus.BAD_REQUEST.value());
      }
    } catch (Exception exception) {
      log.error("fail to lock account  -> Message:%s", exception.getMessage());
    }
    return new CRAPIResponse(UserMessage.ACCOUNT_LOCK_FAILURE, HttpStatus.BAD_REQUEST.value());
  }

  /**
   * @param changePhoneForm contains old phone number and new phone number, api will send otp to
   *     change number to email address.
   * @return send otp to email with random generated otp.
   */
  @Transactional
  @Override
  public CRAPIResponse changePhoneRequest(
      HttpServletRequest request, ChangePhoneForm changePhoneForm) {
    String otp;
    User user;
    ChangePhoneRequest changePhoneRequest;
    // checking if new phone in user login table if present then disallow
    if (userRepository.existsByNumber(changePhoneForm.getNew_number())) {
      return new CRAPIResponse(
          UserMessage.NUMBER_ALREADY_REGISTERED + changePhoneForm.getNew_number(), 403);
    }
    // checking if old phone is registered or not
    if (!userRepository.existsByNumber(changePhoneForm.getOld_number())) {
      return new CRAPIResponse(
          (UserMessage.NUMBER_NOT_REGISTERED) + changePhoneForm.getOld_number(), 404);
    }

    otp = OTPGenerator.generateRandom(4);
    user = getUserFromToken(request);
    // fetching change phone data for user
    changePhoneRequest = changePhoneRepository.findByUser(user);
    if (changePhoneRequest == null) {
      // Creating new object if changePhone data for user in not in database
      changePhoneRequest =
          new ChangePhoneRequest(
              changePhoneForm.getNew_number(), changePhoneForm.getOld_number(), otp, user);
    } else {
      // updating existing record
      changePhoneRequest.setOtp(otp);
      changePhoneRequest.setOldPhone(changePhoneForm.getOld_number());
      changePhoneRequest.setNewPhone(changePhoneForm.getNew_number());
    }
    changePhoneForm.setOtp(otp);
    changePhoneRepository.save(changePhoneRequest);
    smtpMailServer.sendMail(
        user.getEmail(),
        MailBody.changeMailBody(changePhoneForm),
        "crAPI: Change Phone Number OTP");

    return new CRAPIResponse(
        UserMessage.CHANGE_PHONE_MESSAGE + changePhoneForm.getNew_number(), 200);
  }

  /**
   * @param request getting jwt token for user from request header
   * @param changePhoneForm contains old phone number and new phone number, with otp, this function
   *     will verify phone number and otp
   * @return it checks user token and verify with otp if user verify then correct then we will
   *     update email for user.
   */
  @Transactional
  @Override
  public CRAPIResponse verifyPhoneOTP(HttpServletRequest request, ChangePhoneForm changePhoneForm) {
    ChangePhoneRequest changePhoneRequest;
    User user;
    user = getUserFromToken(request);
    changePhoneRequest = changePhoneRepository.findByUser(user);
    if (changePhoneRequest != null) {
      if (changePhoneForm.getOtp() != null
          && changePhoneForm.getOtp().equalsIgnoreCase(changePhoneRequest.getOtp())) {
        if (changePhoneForm.getOld_number().equalsIgnoreCase((user.getNumber()))) {
          if (changePhoneForm.getNew_number().equalsIgnoreCase(changePhoneRequest.getNewPhone())) {
            user.setNumber(changePhoneRequest.getNewPhone());
            userRepository.save(user);
            return new CRAPIResponse(UserMessage.NUMBER_CHANGE_SUCCESSFUL, 200);
          }
          return new CRAPIResponse(UserMessage.NEW_NUMBER_DOES_NOT_BELONG, 403);
        }
        return new CRAPIResponse(UserMessage.OLD_NUMBER_DOES_NOT_BELONG, 403);
      }
      return new CRAPIResponse(UserMessage.INVALID_OTP, 400);
    }

    return new CRAPIResponse(UserMessage.INVALID_CHANGE_REQUEST, 400);
  }
}
