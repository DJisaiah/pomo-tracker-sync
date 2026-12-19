package server

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/DJisaiah/pomotracker-sync/internal/chars"
	"github.com/DJisaiah/pomotracker-sync/internal/config"
	"github.com/DJisaiah/pomotracker-sync/internal/db"
	"github.com/DJisaiah/pomotracker-sync/internal/testutil"
)

type basicHttpRequest struct {
	requestType      string
	header           http.Header
	payload          string
	expectedStatus   int
	expectedResponse string
}

func authResponseFilter(t *testing.T, handler http.HandlerFunc, tt *basicHttpRequest) []byte {
	t.Helper()
	req := httptest.NewRequest(tt.requestType, "/", strings.NewReader(tt.payload))
	req.Header = tt.header
	w := httptest.NewRecorder()
	handler(w, req)
	resp := w.Result()

	if resp.StatusCode != tt.expectedStatus {
		t.Errorf("expected status code %d, got %d", tt.expectedStatus, resp.StatusCode)
	}

	b, err := io.ReadAll(resp.Body)
	defer resp.Body.Close()
	if err != nil {
		t.Fatalf("failed to read response body: %v", err)
	}
	log.Printf("Response body: %s", b)

	if resp.StatusCode == http.StatusOK {
		if resp.Header.Get("Content-Type") != "application/json" {
			t.Errorf("expected content type application/json, got %s", resp.Header.Get("Content-Type"))
			return nil
		}
		var tokenResponse map[string]any
		err = json.Unmarshal(b, &tokenResponse)
		if err != nil {
			t.Fatalf("failed to unmarshal response body: %v", err)
		}

		token, ok := tokenResponse["refreshToken"]
		var refreshToken string
		if ok {
			refreshToken, ok = token.(string)
			if !ok {
				t.Fatalf("refresh token cannot be made a string")
			}
		} else {
			t.Fatalf("refresh token not found in response")
		}
		// 32 byte slice encoded to b64 becomes 44 characters
		dL, err := base64.StdEncoding.DecodeString(refreshToken)
		if err != nil {
			t.Fatalf("failed to decode refresh token: %v", err)
		}
		if len(dL) != 32 {
			t.Errorf("expected refresh token length 32, got %d", len(dL))
		}
		if !chars.StringHasFunc(refreshToken, chars.IsBase32) {
			t.Errorf("failed to decode refresh token (likely not base32 or else): %v", err)
		}
		if len(tokenResponse) > 1 {
			t.Errorf("expected 1 obj in token response, got %d", len(tokenResponse))
		}

		return dL
	}
	if strings.TrimSpace(string(b)) != tt.expectedResponse {
		t.Errorf("expected response body %s, got %s", tt.expectedResponse, b)
	}

	return nil
}

// a user is only considered "added" if theyre in the db and relevant credentials are valid
func checkUserWasAdded(t *testing.T, sa *serverActions, dc *testutil.DummyCrypt, usr *testutil.TestUser, tkn []byte) {
	t.Helper()
	ac, err := sa.queries.FetchCryptByRefreshToken(tkn)
	if err != nil {
		t.Fatalf("failed to fetch crypt by refresh token: %v", err)
	}

	lc := usr.LoginByEmail()
	lc.Username = usr.Username
	if err := dc.VerifyCrypt(&ac, &lc); err != nil {
		t.Fatalf("fetched crypt does not match expected values: %v", err)
	}
}

func TestRegisterIntegration(t *testing.T) {
	dbI, err := testutil.GetDBInstance()
	if err != nil {
		t.Fatalf("failed to get server instance: %v", err)
	}
	defer dbI.Terminate()

	dc, err := testutil.NewDummyCrypt(testutil.ExampleAESMasterKey, testutil.ExampleHashMasterKey)
	if err != nil {
		t.Fatalf("failed to create dummy crypt: %v", err)
	}

	sa, err := loadServerCrypt(&config.Config{
		DBurl:         dbI.DBurl,
		AESMasterKey:  testutil.ExampleAESMasterKeyBytes(),
		HMACMasterKey: testutil.ExampleHashMasterKeyBytes(),
		Queries:       dbI.Queries,
	})
	if err != nil {
		t.Fatalf("failed to load server crypt: %v", err)
	}

	app := application{sa: sa}

	dupEmail := testutil.UserMaya.RegisterConfig()
	dupEmail.Email = testutil.UserSevenKevins.Email

	dupUsername := testutil.UserMaya.RegisterConfig()
	dupUsername.Username = testutil.UserSevenKevins.Username

	dupEmailUpper := testutil.UserMaya.RegisterConfig()
	dupEmailUpper.Email = strings.ToUpper(testutil.UserSevenKevins.Email)

	dupUsernameUpper := testutil.UserMaya.RegisterConfig()
	dupUsernameUpper.Username = strings.ToUpper(testutil.UserSevenKevins.Username)

	disallowedUsername := testutil.UserDarius.RegisterConfig()
	disallowedUsername.Username = "admin"

	sqli1 := testutil.UserMaya.RegisterConfig()
	sqli1.Username = "maya'; DROP TABLE users; --"

	sqli2 := testutil.UserDarius.RegisterConfig()
	sqli2.Email = "test@example.com' OR '1'='1"

	jsonHeader := http.Header{"Content-Type": {"application/json"}}

	tests := []struct {
		name    string
		user    testutil.TestUser
		request basicHttpRequest
	}{
		{
			name: "Valid register 1",
			user: testutil.UserSevenKevins,
			request: basicHttpRequest{
				requestType:    http.MethodPost,
				header:         jsonHeader,
				payload:        testutil.ToJSON(testutil.UserSevenKevins.RegisterConfig()),
				expectedStatus: http.StatusOK,
			},
		},
		{
			name: "Valid register 2",
			user: testutil.UserFreakbob,
			request: basicHttpRequest{
				requestType:    http.MethodPost,
				header:         jsonHeader,
				payload:        testutil.ToJSON(testutil.UserFreakbob.RegisterConfig()),
				expectedStatus: http.StatusOK,
			},
		},
		{
			name: "Valid register but email already exists",
			request: basicHttpRequest{
				requestType:      http.MethodPost,
				header:           jsonHeader,
				payload:          testutil.ToJSON(dupEmail),
				expectedStatus:   http.StatusConflict,
				expectedResponse: db.ErrUserAlreadyExists.Error(),
			},
		},
		{
			name: "Valid register but username already exists",
			request: basicHttpRequest{
				requestType:      http.MethodPost,
				header:           jsonHeader,
				payload:          testutil.ToJSON(dupUsername),
				expectedStatus:   http.StatusConflict,
				expectedResponse: db.ErrUserAlreadyExists.Error(),
			},
		},
		{
			name: "Valid register but email already exists (UPPERCASED)",
			request: basicHttpRequest{
				requestType:      http.MethodPost,
				header:           jsonHeader,
				payload:          testutil.ToJSON(dupEmailUpper),
				expectedStatus:   http.StatusConflict,
				expectedResponse: db.ErrUserAlreadyExists.Error(),
			},
		},
		{
			name: "Valid register but username already exists (UPPERCASED)",
			request: basicHttpRequest{
				requestType:      http.MethodPost,
				header:           jsonHeader,
				payload:          testutil.ToJSON(dupUsernameUpper),
				expectedStatus:   http.StatusConflict,
				expectedResponse: db.ErrUserAlreadyExists.Error(),
			},
		},
		{
			name: "Invalid register: incomplete payload",
			request: basicHttpRequest{
				requestType: http.MethodPost,
				header:      jsonHeader,
				payload: testutil.ToJSON(map[string]any{
					"email":    testutil.UserMaya.Email,
					"username": testutil.UserMaya.Username,
				}),
				expectedStatus:   http.StatusBadRequest,
				expectedResponse: ErrInvalidPayload.Error(),
			},
		},
		{
			name: "Invalid register: disallowed username",
			request: basicHttpRequest{
				requestType:      http.MethodPost,
				header:           jsonHeader,
				payload:          testutil.ToJSON(disallowedUsername),
				expectedStatus:   http.StatusBadRequest,
				expectedResponse: db.ErrInvalidUsername.Error(),
			},
		},
		{
			name: "SQL injection attempt 1",
			request: basicHttpRequest{
				requestType:      http.MethodPost,
				header:           jsonHeader,
				payload:          testutil.ToJSON(sqli1),
				expectedStatus:   http.StatusBadRequest,
				expectedResponse: db.ErrInvalidUsername.Error(),
			},
		},
		{
			name: "SQL injection attempt 2",
			request: basicHttpRequest{
				requestType:      http.MethodPost,
				header:           jsonHeader,
				payload:          testutil.ToJSON(sqli2),
				expectedStatus:   http.StatusBadRequest,
				expectedResponse: db.ErrInvalidEmail.Error(),
			},
		},
	}

	for _, tt := range tests {
		// we are intentionally not clearing tables between these test cases
		t.Run(tt.name, func(t *testing.T) {
			tkn := authResponseFilter(t, app.register, &tt.request)
			if tt.request.expectedStatus == http.StatusOK {
				if tkn == nil {
					t.Fatal("failed to get refresh token from register response")
				}
				checkUserWasAdded(t, sa, &dc, &tt.user, tkn)
			}
		})
	}
}

func TestRegister(t *testing.T) {
	badPassword := testutil.UserSevenKevins.RegisterConfig()
	badPassword.Password = "password1234567"

	badEmail := testutil.UserSevenKevins.RegisterConfig()
	badEmail.Email = "testexample.com"

	badUsername := testutil.UserSevenKevins.RegisterConfig()
	badUsername.Username = "admin"

	tests := []struct {
		name    string
		request basicHttpRequest
		stubErr error
	}{
		{
			name: "valid request 1",
			request: basicHttpRequest{
				requestType:    http.MethodPost,
				header:         http.Header{"Content-Type": {"application/json"}},
				payload:        testutil.ToJSON(testutil.UserSevenKevins.RegisterConfig()),
				expectedStatus: http.StatusOK,
			},
		},
		{
			name: "invalid request -> wrong Content-Type",
			request: basicHttpRequest{
				requestType:      http.MethodPost,
				header:           http.Header{"Content-Type": {"application/xml"}},
				payload:          testutil.ToJSON(testutil.UserSevenKevins.RegisterConfig()),
				expectedStatus:   http.StatusBadRequest,
				expectedResponse: ErrInvalidRequestType.Error(),
			},
		},
		{
			name: "invalid request -> wrong request type",
			request: basicHttpRequest{
				requestType:      http.MethodGet,
				header:           http.Header{"Content-Type": {"application/json"}},
				payload:          testutil.ToJSON(testutil.UserSevenKevins.RegisterConfig()),
				expectedStatus:   http.StatusMethodNotAllowed,
				expectedResponse: ErrInvalidRequestType.Error(),
			},
		},
		{
			name: "invalid payload -> no payload",
			request: basicHttpRequest{
				requestType:      http.MethodPost,
				header:           http.Header{"Content-Type": {"application/json"}},
				payload:          "",
				expectedStatus:   http.StatusBadRequest,
				expectedResponse: ErrInvalidPayload.Error(),
			},
		},
		{
			name: "invalid payload -> invalid password",
			request: basicHttpRequest{
				requestType:      http.MethodPost,
				header:           http.Header{"Content-Type": {"application/json"}},
				payload:          testutil.ToJSON(badPassword),
				expectedStatus:   http.StatusBadRequest,
				expectedResponse: db.ErrInvalidPassword.Error(),
			},
		},
		{
			name: "invalid payload -> bad email",
			request: basicHttpRequest{
				requestType:      http.MethodPost,
				header:           http.Header{"Content-Type": {"application/json"}},
				payload:          testutil.ToJSON(badEmail),
				expectedStatus:   http.StatusBadRequest,
				expectedResponse: db.ErrInvalidEmail.Error(),
			},
		},
		{
			name: "invalid payload -> bad username",
			request: basicHttpRequest{
				requestType:      http.MethodPost,
				header:           http.Header{"Content-Type": {"application/json"}},
				payload:          testutil.ToJSON(badUsername),
				expectedStatus:   http.StatusBadRequest,
				expectedResponse: db.ErrInvalidUsername.Error(),
			},
		},
		{
			name: "invalid payload -> missing fields",
			request: basicHttpRequest{
				requestType: http.MethodPost,
				header:      http.Header{"Content-Type": {"application/json"}},
				payload: testutil.ToJSON(map[string]any{
					"email": testutil.UserSevenKevins.Email,
				}),
				expectedStatus:   http.StatusBadRequest,
				expectedResponse: ErrInvalidPayload.Error(),
			},
		},
		{
			name: "invalid payload -> extra fields",
			request: basicHttpRequest{
				requestType: http.MethodPost,
				header:      http.Header{"Content-Type": {"application/json"}},
				payload: testutil.ToJSON(map[string]any{
					"username":   testutil.UserSevenKevins.Username,
					"password":   testutil.UserSevenKevins.Password,
					"student":    testutil.UserSevenKevins.Student,
					"leftHanded": testutil.UserSevenKevins.LeftHanded,
					"extraField": "extra",
				}),
				expectedStatus:   http.StatusBadRequest,
				expectedResponse: ErrInvalidPayload.Error(),
			},
		},
		{
			name: "invalid request -> completely missing headers",
			request: basicHttpRequest{
				requestType: http.MethodPost,
				header:      http.Header{},
				payload: testutil.ToJSON(map[string]any{
					"Email":    testutil.UserSevenKevins.Email,
					"Username": testutil.UserSevenKevins.Username,
				}),
				expectedStatus:   http.StatusBadRequest,
				expectedResponse: ErrInvalidRequestType.Error(),
			},
		},
		{
			name: "invalid payload -> empty json object",
			request: basicHttpRequest{
				requestType:      http.MethodPost,
				header:           http.Header{"Content-Type": {"application/json"}},
				payload:          `{}`,
				expectedStatus:   http.StatusBadRequest,
				expectedResponse: ErrInvalidPayload.Error(),
			},
		},
		{
			name: "invalid payload -> malformed json",
			request: basicHttpRequest{
				requestType:      http.MethodPost,
				header:           http.Header{"Content-Type": {"application/json"}},
				payload:          `{"Email":`,
				expectedStatus:   http.StatusBadRequest,
				expectedResponse: ErrInvalidPayload.Error(),
			},
		},
		{
			name: "valid payload -> fail to register",
			request: basicHttpRequest{
				requestType:      http.MethodPost,
				header:           http.Header{"Content-Type": {"application/json"}},
				payload:          testutil.ToJSON(testutil.UserSevenKevins.RegisterConfig()),
				expectedStatus:   http.StatusInternalServerError,
				expectedResponse: db.ErrFailedToRegister.Error(),
			},
			stubErr: db.ErrFailedToRegister,
		},
		{
			name: "valid payload -> user already exists",
			request: basicHttpRequest{
				requestType:      http.MethodPost,
				header:           http.Header{"Content-Type": {"application/json"}},
				payload:          testutil.ToJSON(testutil.UserSevenKevins.RegisterConfig()),
				expectedStatus:   http.StatusConflict,
				expectedResponse: db.ErrUserAlreadyExists.Error(),
			},
			stubErr: db.ErrUserAlreadyExists,
		},
	}

	c := &config.Config{
		DBurl:         "",
		AESMasterKey:  make([]byte, 32),
		HMACMasterKey: make([]byte, 32),
		Queries:       nil,
	}
	sa, err := loadServerCrypt(c)
	if err != nil {
		t.Fatalf("failed to load server crypt: %v", err)
	}
	a := application{
		sa: sa,
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.stubErr != nil {
				sa.queries = &testutil.StubUserStore{ErrResult: tt.stubErr}
			} else {
				sa.queries = &testutil.StubUserStore{}
			}
			authResponseFilter(t, a.register, &tt.request)
		})
	}
}

func TestLogin(t *testing.T) {
	badPassword := testutil.UserSevenKevins.LoginByEmail()
	badPassword.Password = "password1234567"

	wrongPassword := testutil.UserSevenKevins.LoginByEmail()
	wrongPassword.Password = testutil.UserFreakbob.Password

	badEmail := testutil.UserSevenKevins.LoginByEmail()
	badEmail.Email = "testexample.com"

	badUsername := testutil.UserSevenKevins.LoginByUsername()
	badUsername.Username = "admin"

	tests := []struct {
		name    string
		request basicHttpRequest
		stubErr error
	}{
		{
			name: "valid request 1",
			request: basicHttpRequest{
				requestType:    http.MethodPost,
				header:         http.Header{"Content-Type": {"application/json"}},
				payload:        testutil.ToJSON(testutil.UserSevenKevins.LoginByEmail()),
				expectedStatus: http.StatusOK,
			},
		},
		{
			name: "invalid request -> wrong Content-Type",
			request: basicHttpRequest{
				requestType:      http.MethodPost,
				header:           http.Header{"Content-Type": {"application/xml"}},
				payload:          testutil.ToJSON(testutil.UserSevenKevins.LoginByEmail()),
				expectedStatus:   http.StatusBadRequest,
				expectedResponse: ErrInvalidRequestType.Error(),
			},
		},
		{
			name: "invalid request -> wrong request type",
			request: basicHttpRequest{
				requestType:      http.MethodGet,
				header:           http.Header{"Content-Type": {"application/json"}},
				payload:          testutil.ToJSON(testutil.UserSevenKevins.LoginByEmail()),
				expectedStatus:   http.StatusMethodNotAllowed,
				expectedResponse: ErrInvalidRequestType.Error(),
			},
		},
		{
			name: "invalid payload -> no payload",
			request: basicHttpRequest{
				requestType:      http.MethodPost,
				header:           http.Header{"Content-Type": {"application/json"}},
				payload:          "",
				expectedStatus:   http.StatusBadRequest,
				expectedResponse: ErrInvalidPayload.Error(),
			},
		},
		{
			name: "invalid payload -> bad password",
			request: basicHttpRequest{
				requestType:      http.MethodPost,
				header:           http.Header{"Content-Type": {"application/json"}},
				payload:          testutil.ToJSON(badPassword),
				expectedStatus:   http.StatusBadRequest,
				expectedResponse: db.ErrInvalidPassword.Error(),
			},
		},
		{
			name: "invalid payload -> bad email",
			request: basicHttpRequest{
				requestType:      http.MethodPost,
				header:           http.Header{"Content-Type": {"application/json"}},
				payload:          testutil.ToJSON(badEmail),
				expectedStatus:   http.StatusBadRequest,
				expectedResponse: db.ErrInvalidEmail.Error(),
			},
		},
		{
			name: "invalid payload -> bad username",
			request: basicHttpRequest{
				requestType:      http.MethodPost,
				header:           http.Header{"Content-Type": {"application/json"}},
				payload:          testutil.ToJSON(badUsername),
				expectedStatus:   http.StatusBadRequest,
				expectedResponse: db.ErrInvalidUsername.Error(),
			},
		},
		{
			name: "invalid payload -> email and username passed",
			request: basicHttpRequest{
				requestType: http.MethodPost,
				header:      http.Header{"Content-Type": {"application/json"}},
				payload: testutil.ToJSON(map[string]any{
					"email":      testutil.UserSevenKevins.Email,
					"username":   testutil.UserSevenKevins.Username,
					"password":   testutil.UserSevenKevins.Password,
					"student":    testutil.UserSevenKevins.Student,
					"leftHanded": testutil.UserSevenKevins.LeftHanded,
				}),
				expectedStatus:   http.StatusBadRequest,
				expectedResponse: ErrInvalidPayload.Error(),
			},
		},
		{
			name: "valid payload with matching account -> incorrect password",
			request: basicHttpRequest{
				requestType:      http.MethodPost,
				header:           http.Header{"Content-Type": {"application/json"}},
				payload:          testutil.ToJSON(wrongPassword),
				expectedStatus:   http.StatusUnauthorized,
				expectedResponse: db.ErrInvalidLogin.Error(),
			},
		},
		{
			name: "valid payload -> non-matching email",
			request: basicHttpRequest{
				requestType:      http.MethodPost,
				header:           http.Header{"Content-Type": {"application/json"}},
				payload:          testutil.ToJSON(testutil.UserSevenKevins.LoginByEmail()),
				expectedStatus:   http.StatusNotFound,
				expectedResponse: db.ErrEmailDoesNotExist.Error(),
			},
			stubErr: db.ErrEmailDoesNotExist,
		},
		{
			name: "valid payload -> non-matching username",
			request: basicHttpRequest{
				requestType:      http.MethodPost,
				header:           http.Header{"Content-Type": {"application/json"}},
				payload:          testutil.ToJSON(testutil.UserSevenKevins.LoginByUsername()),
				expectedStatus:   http.StatusNotFound,
				expectedResponse: db.ErrUsernameDoesNotExist.Error(),
			},
			stubErr: db.ErrUsernameDoesNotExist,
		},
		{
			name: "invalid payload -> missing fields",
			request: basicHttpRequest{
				requestType: http.MethodPost,
				header:      http.Header{"Content-Type": {"application/json"}},
				payload: testutil.ToJSON(map[string]any{
					"email": testutil.UserSevenKevins.Email,
				}),
				expectedStatus:   http.StatusBadRequest,
				expectedResponse: ErrInvalidPayload.Error(),
			},
		},
		{
			name: "invalid payload -> extra fields",
			request: basicHttpRequest{
				requestType: http.MethodPost,
				header:      http.Header{"Content-Type": {"application/json"}},
				payload: testutil.ToJSON(map[string]any{
					"email":      testutil.UserSevenKevins.Email,
					"password":   testutil.UserSevenKevins.Password,
					"student":    testutil.UserSevenKevins.Student,
					"leftHanded": testutil.UserSevenKevins.LeftHanded,
					"extraField": "extra",
				}),
				expectedStatus:   http.StatusBadRequest,
				expectedResponse: ErrInvalidPayload.Error(),
			},
		},
		{
			name: "invalid request -> completely missing headers",
			request: basicHttpRequest{
				requestType: http.MethodPost,
				header:      http.Header{},
				payload: testutil.ToJSON(map[string]any{
					"Username": testutil.UserSevenKevins.Username,
				}),
				expectedStatus:   http.StatusBadRequest,
				expectedResponse: ErrInvalidRequestType.Error(),
			},
		},
		{
			name: "invalid payload -> empty json object",
			request: basicHttpRequest{
				requestType:      http.MethodPost,
				header:           http.Header{"Content-Type": {"application/json"}},
				payload:          `{}`,
				expectedStatus:   http.StatusBadRequest,
				expectedResponse: ErrInvalidPayload.Error(),
			},
		},
		{
			name: "invalid payload -> malformed json",
			request: basicHttpRequest{
				requestType:      http.MethodPost,
				header:           http.Header{"Content-Type": {"application/json"}},
				payload:          `{"Email":`,
				expectedStatus:   http.StatusBadRequest,
				expectedResponse: ErrInvalidPayload.Error(),
			},
		},
		{
			name: "valid payload -> failed to login",
			request: basicHttpRequest{
				requestType:      http.MethodPost,
				header:           http.Header{"Content-Type": {"application/json"}},
				payload:          testutil.ToJSON(testutil.UserSevenKevins.LoginByEmail()),
				expectedStatus:   http.StatusInternalServerError,
				expectedResponse: db.ErrFailedToLogin.Error(),
			},
			stubErr: db.ErrFailedToLogin,
		},
	}

	c := &config.Config{
		DBurl:         "",
		AESMasterKey:  make([]byte, 32),
		HMACMasterKey: make([]byte, 32),
		Queries:       nil,
	}
	sa, err := loadServerCrypt(c)
	if err != nil {
		t.Fatalf("failed to load server crypt: %v", err)
	}
	a := application{
		sa: sa,
	}

	rc := testutil.UserSevenKevins.RegisterConfig()
	stubUser, err := sa.crypt.generateUserCrypt(&rc)
	if err != nil {
		t.Fatalf("failed to generate stub user crypt: %v", err)
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.stubErr != nil {
				sa.queries = &testutil.StubUserStore{ErrResult: tt.stubErr}
			} else {
				sa.queries = &testutil.StubUserStore{AuthCryptResult: *stubUser}
			}
			authResponseFilter(t, a.login, &tt.request)
		})
	}
}
