#
# Licensed under the Apache License, Version 2.0 (the “License”);
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#         http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an “AS IS” BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
"""
Authentication of the http requests by the identity the gateway sets.

POC: login and logout are done by Keycloak through Kong (kong-oidc). There is
no crAPI token any more: Kong keeps the tokens (backend for frontend) and only
sends the identity upstream, in the header X-Userinfo (base64 of the userinfo
JSON). Kong always erases this header when a client sends it, and crAPI
publishes no port. The header is not signed (limit of the POC). The crAPI
account is created by identity (GET /identity/api/auth/session).
"""
import base64
import binascii
import json
import logging
from functools import wraps
from rest_framework import status
from rest_framework.response import Response
from utils import messages
from crapi.user.models import User

logger = logging.getLogger()


def gateway_email(request):
    """
    :param request: django request
    :return: email of the gateway identity, or None when the header is
        missing, unreadable, without email or with an unverified email
    """
    header = request.META.get("HTTP_X_USERINFO")
    if not header:
        return None
    try:
        user = json.loads(base64.b64decode(header.strip(), validate=True))
    except (binascii.Error, ValueError):
        logger.debug("unreadable gateway identity header")
        return None
    if not isinstance(user, dict) or user.get("email_verified") is not True:
        return None
    email = user.get("email")
    if not isinstance(email, str) or not email.strip():
        return None
    return email.strip().lower()


def jwt_auth_required(func):
    """
    decorator for authorizing http requests (name kept from crAPI: there is no
    JWT any more, the user comes from the gateway identity)
    :param func: view function of the api
    :return: a new view function which
        calls the actual view function if authorized
        returns error message if not authorized
    """

    @wraps(func)
    def new_func(*args, **kwargs):
        request = args[1]
        email = gateway_email(request)
        if email is None:
            logger.debug("gateway identity not found in request header")
            return Response(
                {"message": messages.IDENTITY_REQUIRED},
                status=status.HTTP_401_UNAUTHORIZED,
                content_type="application/json",
            )
        try:
            user = User.objects.get(email=email)
        except User.DoesNotExist:
            logger.debug("no crAPI account for the gateway identity")
            return Response(
                {"message": messages.INVALID_IDENTITY},
                status=status.HTTP_401_UNAUTHORIZED,
                content_type="application/json",
            )
        # Add user object to the view function if authorized
        kwargs["user"] = user
        return func(*args, **kwargs)

    return new_func
