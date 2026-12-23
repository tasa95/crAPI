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

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import org.junit.Test;
import org.junit.jupiter.api.Assertions;
import org.springframework.mock.web.MockHttpServletRequest;

public class GatewayIdentityTest {

  private static MockHttpServletRequest request(String json) {
    MockHttpServletRequest request = new MockHttpServletRequest();
    if (json != null) {
      request.addHeader(
          GatewayIdentity.HEADER,
          Base64.getEncoder().encodeToString(json.getBytes(StandardCharsets.UTF_8)));
    }
    return request;
  }

  @Test
  public void readsAVerifiedIdentity() {
    GatewayIdentity id =
        GatewayIdentity.fromRequest(
            request(
                "{\"sub\":\"s1\",\"email\":\"Bob@Example.test\",\"email_verified\":true,"
                    + "\"preferred_username\":\"bob\"}"));
    Assertions.assertNotNull(id);
    Assertions.assertEquals("s1", id.getSub());
    Assertions.assertEquals("bob@example.test", id.getEmail());
    Assertions.assertEquals("bob", id.getName());
  }

  @Test
  public void noHeaderIsNoIdentity() {
    Assertions.assertNull(GatewayIdentity.fromRequest(request(null)));
  }

  @Test
  public void unverifiedEmailIsNoIdentity() {
    Assertions.assertNull(
        GatewayIdentity.fromRequest(
            request("{\"sub\":\"s1\",\"email\":\"bob@example.test\",\"email_verified\":false}")));
    Assertions.assertNull(
        GatewayIdentity.fromRequest(request("{\"sub\":\"s1\",\"email\":\"bob@example.test\"}")));
  }

  @Test
  public void missingEmailIsNoIdentity() {
    Assertions.assertNull(
        GatewayIdentity.fromRequest(request("{\"sub\":\"s1\",\"email_verified\":true}")));
  }

  @Test
  public void garbageIsNoIdentity() {
    MockHttpServletRequest request = new MockHttpServletRequest();
    request.addHeader(GatewayIdentity.HEADER, "not base64 !!");
    Assertions.assertNull(GatewayIdentity.fromRequest(request));
    Assertions.assertNull(GatewayIdentity.fromRequest(request("not json")));
  }
}
