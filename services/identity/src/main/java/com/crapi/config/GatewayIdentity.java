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

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.servlet.http.HttpServletRequest;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import lombok.extern.slf4j.Slf4j;

/**
 * Identity of the user, set by the gateway (POC: Kong + kong-oidc).
 *
 * <p>The gateway runs the OIDC flow with Keycloak and keeps the tokens (backend for frontend):
 * crAPI receives no token, only the header {@code X-Userinfo}, base64 of the userinfo JSON. The
 * gateway always erases this header when a client sends it, and crAPI publishes no port: only the
 * gateway can set it. The header is not signed (limit of the POC).
 */
@Slf4j
public final class GatewayIdentity {

  public static final String HEADER = "X-Userinfo";

  private static final ObjectMapper MAPPER = new ObjectMapper();

  private final String sub;
  private final String email;
  private final String name;

  private GatewayIdentity(String sub, String email, String name) {
    this.sub = sub;
    this.email = email;
    this.name = name;
  }

  /**
   * @return the identity of the request, or null when the header is missing, unreadable, without
   *     email, or with an email Keycloak has not verified (otherwise changing one's email in
   *     Keycloak would give the crAPI account of someone else).
   */
  public static GatewayIdentity fromRequest(HttpServletRequest request) {
    String header = request.getHeader(HEADER);
    if (header == null || header.isBlank()) {
      return null;
    }
    try {
      byte[] json = Base64.getDecoder().decode(header.trim());
      JsonNode user = MAPPER.readTree(new String(json, StandardCharsets.UTF_8));
      String email = text(user, "email");
      String sub = text(user, "sub");
      if (email == null || sub == null) {
        log.warn("gateway identity without email or sub");
        return null;
      }
      if (!user.path("email_verified").asBoolean(false)) {
        log.warn("gateway identity with an unverified email");
        return null;
      }
      String name = text(user, "name");
      if (name == null) {
        name = text(user, "preferred_username");
      }
      return new GatewayIdentity(sub, email.toLowerCase(), name != null ? name : email);
    } catch (IllegalArgumentException | java.io.IOException e) {
      log.warn("unreadable gateway identity header");
      return null;
    }
  }

  private static String text(JsonNode node, String field) {
    JsonNode value = node.get(field);
    if (value == null || value.isNull()) {
      return null;
    }
    String s = value.asText();
    return s.isBlank() ? null : s;
  }

  public String getSub() {
    return sub;
  }

  public String getEmail() {
    return email;
  }

  public String getName() {
    return name;
  }
}
