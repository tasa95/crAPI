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

import { put, takeLatest } from "redux-saga/effects";
import { APIService, requestURLS } from "../constants/APIConstant";
import actionTypes from "../constants/actionTypes";
import responseTypes from "../constants/responseTypes";
import {
  OTP_VERIFIED,
  OTP_NOT_VERIFIED,
  PASSWORD_CHANGED,
  PASSWORD_NOT_CHANGED,
  TOKEN_NOT_SENT,
  EMAIL_CHANGED,
  EMAIL_NOT_CHANGED,
  SESSION_FAILED,
} from "../constants/messages";
import MyAction from "../types/action";

// Placeholder kept in the state instead of a token (there is none: the
// gateway holds the session). The Authorization headers the sagas still send
// are removed by the gateway.
const GATEWAY_SESSION = "gateway-session";

interface Response {
  ok: boolean;
  status?: number;
  json: () => Promise<any>;
}

/**
 * Check the gateway session (POC: Kong + Keycloak hold the session, crAPI
 * has no token any more). An invalid session clears the local state.
 */
export function* validateAccessToken(
  action: MyAction,
): Generator<any, void, any> {
  let receivedResponse: Partial<Response> = {};
  try {
    yield put({ type: actionTypes.FETCHING_DATA });
    const getUrl = APIService.IDENTITY_SERVICE + requestURLS.SESSION;
    const responseJSON = yield fetch(getUrl, { method: "GET" }).then(
      (response: Response) => {
        receivedResponse = response;
        return response.json();
      },
    );

    yield put({ type: actionTypes.FETCHED_DATA, payload: responseJSON });
    if (!receivedResponse.ok) {
      yield put({
        type: actionTypes.INVALID_SESSION,
      });
    }
  } catch (e) {
    console.log("validateAccessToken error", e);
    yield put({ type: actionTypes.FETCHED_DATA, payload: null });
  }
}

/**
 * Login through the gateway session: Keycloak has authenticated the user
 * before this page was served. GET session creates the crAPI account on the
 * first visit; no token is returned, the browser only holds the gateway
 * session cookie.
 * @payload {Function} payload.callback - Callback method
 */
export function* logIn(action: MyAction): Generator<any, void, any> {
  const { callback } = action.payload;
  let receivedResponse: Partial<Response> = {};
  try {
    yield put({ type: actionTypes.FETCHING_DATA });

    const sessionUrl = APIService.IDENTITY_SERVICE + requestURLS.SESSION;
    yield fetch(sessionUrl, { method: "GET" }).then((response: Response) => {
      receivedResponse = response;
      return response.json();
    });
    if (!receivedResponse.ok) {
      throw receivedResponse;
    }

    const getUrl = APIService.IDENTITY_SERVICE + requestURLS.GET_USER;
    const userResponseJSON = yield fetch(getUrl, { method: "GET" }).then(
      (response: Response) => {
        receivedResponse = response;
        return response.json();
      },
    );
    if (!receivedResponse.ok) {
      throw receivedResponse;
    }

    yield put({
      type: actionTypes.LOGGED_IN,
      payload: { token: GATEWAY_SESSION, user: userResponseJSON },
    });
    callback(responseTypes.SUCCESS, userResponseJSON.role);
  } catch (e) {
    yield put({ type: actionTypes.FETCHED_DATA, payload: receivedResponse });
    // 401: no gateway session, the user must go through Keycloak again.
    callback(
      receivedResponse.status === 401
        ? responseTypes.REDIRECT
        : responseTypes.FAILURE,
      SESSION_FAILED,
    );
  }
}

/**
 * Verify OTP for change Phone Number

 * @payload {string} payload.old_number - User number
 * @payload {string} payload.new_number - User new number
 * @payload {string} payload.otp - OTP received through mail
 */
export function* verifyPhoneNumberOTP(
  action: MyAction,
): Generator<any, void, any> {
  const { accessToken, old_number, new_number, otp, callback } = action.payload;

  let receivedResponse: Partial<Response> = {};
  try {
    yield put({ type: actionTypes.FETCHING_DATA });
    const postUrl =
      APIService.IDENTITY_SERVICE + requestURLS.VERIFY_PHONE_NUMBER_OTP;
    const headers = {
      "Content-Type": "application/json",
      Authorization: `Bearer ${accessToken}`,
    };

    const responseJSON = yield fetch(postUrl, {
      headers,
      method: "POST",
      body: JSON.stringify({ old_number, new_number, otp }),
    }).then((response: Response) => {
      receivedResponse = response;
      if (receivedResponse.ok) return response;
      return response.json();
    });

    yield put({ type: actionTypes.FETCHED_DATA, payload: receivedResponse });
    if (receivedResponse.ok) {
      callback(responseTypes.SUCCESS, OTP_VERIFIED);
      yield put({
        type: actionTypes.PHONE_NUMBER_VERIFIED,
        payload: { new_number },
      });
    } else if (receivedResponse.status === 503)
      callback(responseTypes.REDIRECT, responseJSON.message);
    else callback(responseTypes.FAILURE, responseJSON.message);
  } catch (e) {
    yield put({ type: actionTypes.FETCHED_DATA, payload: receivedResponse });
    callback(responseTypes.FAILURE, OTP_NOT_VERIFIED);
  }
}

/**
 * Change user password

 * @payload {string} payload.accessToken - Access token of the user
 * @payload {string} payload.password - New password
 * @payload {Function} payload.callback - Callback method
 */
export function* resetPassword(action: MyAction): Generator<any, void, any> {
  const { accessToken, password, callback } = action.payload;
  let receivedResponse: Partial<Response> = {};
  try {
    yield put({ type: actionTypes.FETCHING_DATA });
    const postUrl = APIService.IDENTITY_SERVICE + requestURLS.RESET_PASSWORD;
    const headers = {
      "Content-Type": "application/json",
      Authorization: `Bearer ${accessToken}`,
    };

    yield fetch(postUrl, {
      headers,
      method: "POST",
      body: JSON.stringify({ password }),
    }).then((response: Response) => {
      receivedResponse = response;
      return response;
    });

    yield put({ type: actionTypes.FETCHED_DATA, payload: receivedResponse });
    if (receivedResponse.ok) {
      callback(responseTypes.SUCCESS, PASSWORD_CHANGED);
    } else {
      callback(responseTypes.FAILURE, PASSWORD_NOT_CHANGED);
    }
  } catch (e) {
    yield put({ type: actionTypes.FETCHED_DATA, payload: receivedResponse });
    callback(responseTypes.FAILURE, PASSWORD_NOT_CHANGED);
  }
}

/**
 * Request for changing email

 * @payload {string} payload.accessToken - Access token of the user
 * @payload {string} payload.old_email - Old email id of the user
 * @payload {string} payload.new_email - New email id entered by the user
 * @payload {Function} payload.callback - Callback method
 */
export function* changeEmail(action: MyAction): Generator<any, void, any> {
  const { accessToken, old_email, new_email, callback } = action.payload;
  let receivedResponse: Partial<Response> = {};
  try {
    yield put({ type: actionTypes.FETCHING_DATA });
    const postUrl = APIService.IDENTITY_SERVICE + requestURLS.CHANGE_EMAIL;
    const headers = {
      "Content-Type": "application/json",
      Authorization: `Bearer ${accessToken}`,
    };

    const responseJSON = yield fetch(postUrl, {
      headers,
      method: "POST",
      body: JSON.stringify({ old_email, new_email }),
    }).then((response: Response) => {
      receivedResponse = response;
      return response.json();
    });

    yield put({ type: actionTypes.FETCHED_DATA, payload: receivedResponse });
    if (receivedResponse.ok) {
      callback(responseTypes.SUCCESS, responseJSON.message);
    } else {
      callback(responseTypes.FAILURE, responseJSON.message);
    }
  } catch (e) {
    yield put({ type: actionTypes.FETCHED_DATA, payload: receivedResponse });
    callback(responseTypes.FAILURE, TOKEN_NOT_SENT);
  }
}
/**
 * Request for changing email

 * @payload {string} payload.accessToken - Access token of the user
 * @payload {string} payload.old_email - Old Phone Number of the user
 * @payload {string} payload.new_email - New Phone Number entered by the user
 * @payload {Function} payload.callback - Callback method
 */
export function* changePhoneNumber(
  action: MyAction,
): Generator<any, void, any> {
  const { accessToken, old_number, new_number, callback } = action.payload;
  let receivedResponse: Partial<Response> = {};
  try {
    yield put({ type: actionTypes.FETCHING_DATA });
    const postUrl =
      APIService.IDENTITY_SERVICE + requestURLS.CHANGE_PHONE_NUMBER;
    const headers = {
      "Content-Type": "application/json",
      Authorization: `Bearer ${accessToken}`,
    };

    const responseJSON = yield fetch(postUrl, {
      headers,
      method: "POST",
      body: JSON.stringify({ old_number, new_number }),
    }).then((response: Response) => {
      receivedResponse = response;
      return response.json();
    });

    yield put({ type: actionTypes.FETCHED_DATA, payload: receivedResponse });
    if (receivedResponse.ok) {
      callback(responseTypes.SUCCESS, responseJSON.message);
    } else {
      callback(responseTypes.FAILURE, responseJSON.message);
    }
  } catch (e) {
    yield put({ type: actionTypes.FETCHED_DATA, payload: receivedResponse });
    callback(responseTypes.FAILURE, TOKEN_NOT_SENT);
  }
}

/**
 * Verify token and change email

 * @payload {string} payload.accessToken - Access token of the user
 * @payload {string} payload.new_email - New email id entered by the user
 * @payload {string} payload.token - Token sent to new_email id
 * @payload {Function} payload.callback - Callback method
 */
export function* verifyToken(action: MyAction): Generator<any, void, any> {
  const { accessToken, callback, new_email, token } = action.payload;
  let receivedResponse: Partial<Response> = {};
  try {
    yield put({ type: actionTypes.FETCHING_DATA });
    const postUrl = APIService.IDENTITY_SERVICE + requestURLS.VERIFY_TOKEN;
    const headers = {
      "Content-Type": "application/json",
      Authorization: `Bearer ${accessToken}`,
    };

    const responseJSON = yield fetch(postUrl, {
      headers,
      method: "POST",
      body: JSON.stringify({ new_email, token }),
    }).then((response) => {
      receivedResponse = response;
      return response.json();
    });

    yield put({ type: actionTypes.FETCHED_DATA, payload: receivedResponse });
    if (receivedResponse.ok) {
      callback(responseTypes.SUCCESS, EMAIL_CHANGED);
    } else {
      callback(responseTypes.FAILURE, responseJSON.message);
    }
  } catch (e) {
    yield put({ type: actionTypes.FETCHED_DATA, payload: receivedResponse });
    callback(responseTypes.FAILURE, EMAIL_NOT_CHANGED);
  }
}

export function* userActionWatcher() {
  yield takeLatest(actionTypes.LOG_IN, logIn);
  yield takeLatest(actionTypes.VALIDATE_ACCESS_TOKEN, validateAccessToken);
  yield takeLatest(actionTypes.RESET_PASSWORD, resetPassword);
  yield takeLatest(actionTypes.CHANGE_EMAIL, changeEmail);
  yield takeLatest(actionTypes.VERIFY_TOKEN, verifyToken);
  yield takeLatest(actionTypes.CHANGE_PHONE_NUMBER, changePhoneNumber);
  yield takeLatest(actionTypes.VERIFY_PHONE_NUMBER_OTP, verifyPhoneNumberOTP);
}
