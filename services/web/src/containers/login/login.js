/*
 *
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

import React, { useEffect, useState } from "react";
import { connect } from "react-redux";
import PropTypes from "prop-types";
import Login from "../../components/login/login";
import { logInUserAction } from "../../actions/userActions";
import responseTypes from "../../constants/responseTypes";
import roleTypes from "../../constants/roleTypes";
import { useNavigate } from "react-router-dom";
import {
  gatewaySessionOpened,
  renewGatewaySession,
} from "../../gatewaySession";

// POC: opens the crAPI session from the gateway session (Keycloak), no form.
const LoginContainer = (props) => {
  const navigate = useNavigate();
  const { logInUser } = props;

  const [hasErrored, setHasErrored] = useState(false);
  const [errorMessage, setErrorMessage] = useState("");

  useEffect(() => {
    logInUser({
      callback: (res, data) => {
        if (res === responseTypes.SUCCESS) {
          gatewaySessionOpened();
          navigate(
            data === roleTypes.ROLE_MECHANIC
              ? "/mechanic-dashboard"
              : "/dashboard",
          );
        } else if (res !== responseTypes.REDIRECT || !renewGatewaySession()) {
          setHasErrored(true);
          setErrorMessage(data);
        }
      },
    });
  }, [logInUser, navigate]);

  return <Login hasErrored={hasErrored} errorMessage={errorMessage} />;
};

const mapDispatchToProps = {
  logInUser: logInUserAction,
};

LoginContainer.propTypes = {
  logInUser: PropTypes.func,
};

export default connect(null, mapDispatchToProps)(LoginContainer);
