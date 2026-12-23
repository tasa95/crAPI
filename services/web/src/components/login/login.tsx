/*
 *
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

import "./login.css";

import { Card, Spin } from "antd";
import React from "react";

/**
 * Login page. POC: there is no crAPI login form any more. The gateway (Kong +
 * Keycloak) has authenticated the user before serving this page; the page only
 * opens the crAPI session, or offers to log out on failure.
 */
interface LoginProps {
  hasErrored?: boolean;
  errorMessage?: string;
}

const Login: React.FC<LoginProps> = ({
  hasErrored = false,
  errorMessage = "",
}) => {
  return (
    <div className="container">
      <Card title="Login" bordered={false} className="form-card">
        {hasErrored ? (
          <div className="form-actions">
            <div className="error-message">{errorMessage}</div>
            <a className="alternative-style" href="/logout">
              Log out
            </a>
          </div>
        ) : (
          <Spin tip="Opening your session..." />
        )}
      </Card>
    </div>
  );
};

export default Login;
