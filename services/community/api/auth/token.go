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

package auth

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"

	"crapi.proj/goservice/api/models"
	"github.com/jinzhu/gorm"
)

// GatewayIdentityHeader is set by the gateway (POC: Kong + kong-oidc): base64
// of the userinfo JSON of the Keycloak user. There is no crAPI token any more:
// Kong keeps the tokens (backend for frontend). Kong always erases this header
// when a client sends it, and crAPI publishes no port. Not signed (limit of
// the POC).
const GatewayIdentityHeader = "X-Userinfo"

type gatewayUser struct {
	Email         string `json:"email"`
	EmailVerified bool   `json:"email_verified"`
}

// GatewayEmail returns the email of the gateway identity, or an error when
// the header is missing, unreadable, without email or with an unverified email.
func GatewayEmail(r *http.Request) (string, error) {
	header := strings.TrimSpace(r.Header.Get(GatewayIdentityHeader))
	if header == "" {
		return "", errors.New("no gateway identity")
	}
	raw, err := base64.StdEncoding.DecodeString(header)
	if err != nil {
		return "", errors.New("unreadable gateway identity")
	}
	var user gatewayUser
	if err := json.Unmarshal(raw, &user); err != nil {
		return "", errors.New("unreadable gateway identity")
	}
	email := strings.ToLower(strings.TrimSpace(user.Email))
	if email == "" || !user.EmailVerified {
		return "", errors.New("gateway identity without a verified email")
	}
	return email, nil
}

// ExtractTokenID (name kept from crAPI) checks the gateway identity, then that
// its email has a crAPI account (FindAuthorByEmail also sets the current author).
func ExtractTokenID(r *http.Request, db *gorm.DB) (uint32, error) {
	email, err := GatewayEmail(r)
	if err != nil {
		log.Println(err)
		return 0, errors.New("Unauthorized")
	}
	return 0, CheckTokenInDB(email, db)
}

// CheckTokenInDB call FindUserByEmail and check that email in postgres database
func CheckTokenInDB(username string, db *gorm.DB) error {
	email := fmt.Sprintf("%v", username)
	//Calling user model for database query
	num, err := models.FindAuthorByEmail(email, db)

	if num != nil {
		return nil
	}
	if err != nil {
		return err
	}
	return err

}

// Pretty display the claims licely in the terminal
func Pretty(data interface{}) {
	b, err := json.MarshalIndent(data, "", " ")
	if err != nil {
		log.Println(err)
		return
	}

	log.Println(string(b))
}
