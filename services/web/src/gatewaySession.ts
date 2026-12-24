/*
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *         http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

// POC: the session is held by the gateway (Kong + Keycloak). Only a page load,
// never a fetch, can go through the Keycloak login: these helpers leave the
// application to end the session or to log in again.

const LOGIN_ATTEMPT = "gateway-login-attempt";

let leaving = false;

/** End the gateway and Keycloak sessions. */
export const endGatewaySession = (): void => {
  leaving = true;
  window.location.assign("/logout");
};

/**
 * No gateway session any more: reload the page, the gateway redirects it to
 * Keycloak. Only once until a session opens, to never loop.
 * @returns false when a reload has already been tried
 */
export const renewGatewaySession = (): boolean => {
  // A reload would cancel the navigation to /logout: the Keycloak session
  // would stay open and log the user back in.
  if (leaving) return true;
  if (sessionStorage.getItem(LOGIN_ATTEMPT)) return false;
  sessionStorage.setItem(LOGIN_ATTEMPT, "1");
  leaving = true;
  window.location.reload();
  return true;
};

/** A session is open: allow a new login attempt later. */
export const gatewaySessionOpened = (): void => {
  sessionStorage.removeItem(LOGIN_ATTEMPT);
};
