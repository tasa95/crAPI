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

package com.crapi.config;

import com.crapi.constant.UserMessage;
import com.crapi.service.Impl.UserDetailsServiceImpl;
import com.crapi.service.UserRegistrationService;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.web.authentication.WebAuthenticationDetailsSource;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * Authenticates the request with the identity set by the gateway ({@link GatewayIdentity}). There
 * is no crAPI token any more (POC: login and logout by Keycloak through Kong). The crAPI account is
 * created on the first request of a Keycloak user.
 */
@Slf4j
public class GatewayIdentityFilter extends OncePerRequestFilter {

  @Autowired private UserDetailsServiceImpl userDetailsService;

  @Autowired private UserRegistrationService userRegistrationService;

  @Override
  protected void doFilterInternal(
      HttpServletRequest request, HttpServletResponse response, FilterChain filterChain)
      throws ServletException, IOException {
    try {
      String email = getUserFromRequest(request);
      if (email != null) {
        UserDetails userDetails = userDetailsService.loadUserByUsername(email);
        if (userDetails.isAccountNonLocked()) {
          UsernamePasswordAuthenticationToken authentication =
              new UsernamePasswordAuthenticationToken(
                  userDetails, null, userDetails.getAuthorities());
          authentication.setDetails(new WebAuthenticationDetailsSource().buildDetails(request));
          SecurityContextHolder.getContext().setAuthentication(authentication);
        } else {
          log.error(UserMessage.ACCOUNT_LOCKED_MESSAGE);
          response.sendError(
              HttpServletResponse.SC_UNAUTHORIZED, UserMessage.ACCOUNT_LOCKED_MESSAGE);
          return;
        }
      }
    } catch (Exception e) {
      log.error("Can NOT set user authentication -> Message: {}", e.getMessage());
    }
    filterChain.doFilter(request, response);
  }

  /**
   * @return email of the gateway identity, after creating its crAPI account when missing; null
   *     without a valid identity.
   */
  public String getUserFromRequest(HttpServletRequest request) {
    GatewayIdentity identity = GatewayIdentity.fromRequest(request);
    if (identity == null) {
      return null;
    }
    userRegistrationService.provisionUser(identity);
    return identity.getEmail();
  }
}
