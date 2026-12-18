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

func TestRegisterIntegration(t *testing.T) {
	dbI, err := testutil.GetDBInstance()
	if err != nil {
		t.Fatalf("failed to get server instance: %v", err)
	}
	defer dbI.Terminate()

	tests := []struct {
		name             string
		requestType      string
		header           http.Header
		payload          string
		expectedStatus   int
		expectedResponse string
	}{}

	for _, tt := range tests {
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
		name             string
		requestType      string
		header           http.Header
		payload          string
		expectedStatus   int
		expectedResponse string
		stubErr          error
	}{
		{
			name:           "valid request 1",
			requestType:    http.MethodPost,
			header:         http.Header{"Content-Type": {"application/json"}},
			payload:        testutil.ToJSON(testutil.UserSevenKevins.RegisterConfig()),
			expectedStatus: http.StatusOK,
		},
		{
			name:             "invalid request -> wrong Content-Type",
			requestType:      http.MethodPost,
			header:           http.Header{"Content-Type": {"application/xml"}},
			payload:          testutil.ToJSON(testutil.UserSevenKevins.RegisterConfig()),
			expectedStatus:   http.StatusBadRequest,
			expectedResponse: ErrInvalidRequestType.Error(),
		},
		{
			name:             "invalid request -> wrong request type",
			requestType:      http.MethodGet,
			header:           http.Header{"Content-Type": {"application/json"}},
			payload:          testutil.ToJSON(testutil.UserSevenKevins.RegisterConfig()),
			expectedStatus:   http.StatusMethodNotAllowed,
			expectedResponse: ErrInvalidRequestType.Error(),
		},
		{
			name:             "invalid payload -> no payload",
			requestType:      http.MethodPost,
			header:           http.Header{"Content-Type": {"application/json"}},
			payload:          "",
			expectedStatus:   http.StatusBadRequest,
			expectedResponse: ErrInvalidPayload.Error(),
		},
		{
			name:             "invalid payload -> invalid password",
			requestType:      http.MethodPost,
			header:           http.Header{"Content-Type": {"application/json"}},
			payload:          testutil.ToJSON(badPassword),
			expectedStatus:   http.StatusBadRequest,
			expectedResponse: db.ErrInvalidPassword.Error(),
		},
		{
			name:             "invalid payload -> bad email",
			requestType:      http.MethodPost,
			header:           http.Header{"Content-Type": {"application/json"}},
			payload:          testutil.ToJSON(badEmail),
			expectedStatus:   http.StatusBadRequest,
			expectedResponse: db.ErrInvalidEmail.Error(),
		},
		{
			name:             "invalid payload -> bad username",
			requestType:      http.MethodPost,
			header:           http.Header{"Content-Type": {"application/json"}},
			payload:          testutil.ToJSON(badUsername),
			expectedStatus:   http.StatusBadRequest,
			expectedResponse: db.ErrInvalidUsername.Error(),
		},
		{
			name:        "invalid payload -> missing fields",
			requestType: http.MethodPost,
			header:      http.Header{"Content-Type": {"application/json"}},
			payload: testutil.ToJSON(map[string]any{
				"email": testutil.UserSevenKevins.Email,
			}),
			expectedStatus:   http.StatusBadRequest,
			expectedResponse: ErrInvalidPayload.Error(),
		},
		{
			name:        "invalid payload -> extra fields",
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
		{
			name:        "invalid request -> completely missing headers",
			requestType: http.MethodPost,
			header:      http.Header{},
			payload: testutil.ToJSON(map[string]any{
				"Email":    testutil.UserSevenKevins.Email,
				"Username": testutil.UserSevenKevins.Username,
			}),
			expectedStatus:   http.StatusBadRequest,
			expectedResponse: ErrInvalidRequestType.Error(),
		},
		{
			name:             "invalid payload -> empty json object",
			requestType:      http.MethodPost,
			header:           http.Header{"Content-Type": {"application/json"}},
			payload:          `{}`,
			expectedStatus:   http.StatusBadRequest,
			expectedResponse: ErrInvalidPayload.Error(),
		},
		{
			name:             "invalid payload -> malformed json",
			requestType:      http.MethodPost,
			header:           http.Header{"Content-Type": {"application/json"}},
			payload:          `{"Email":`,
			expectedStatus:   http.StatusBadRequest,
			expectedResponse: ErrInvalidPayload.Error(),
		},
		{
			name:             "valid payload -> fail to register",
			requestType:      http.MethodPost,
			header:           http.Header{"Content-Type": {"application/json"}},
			payload:          testutil.ToJSON(testutil.UserSevenKevins.RegisterConfig()),
			expectedStatus:   http.StatusInternalServerError,
			expectedResponse: db.ErrFailedToRegister.Error(),
			stubErr:          db.ErrFailedToRegister,
		},
		{
			name:             "valid payload -> user already exists",
			requestType:      http.MethodPost,
			header:           http.Header{"Content-Type": {"application/json"}},
			payload:          testutil.ToJSON(testutil.UserSevenKevins.RegisterConfig()),
			expectedStatus:   http.StatusConflict,
			expectedResponse: db.ErrUserAlreadyExists.Error(),
			stubErr:          db.ErrUserAlreadyExists,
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
			req := httptest.NewRequest(tt.requestType, "/", strings.NewReader(tt.payload))
			req.Header = tt.header
			w := httptest.NewRecorder()
			a.register(w, req)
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
					return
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
				if dL, err := base64.StdEncoding.DecodeString(refreshToken); len(dL) != 32 {
					if err != nil {
						t.Fatalf("failed to decode refresh token: %v", err)
					}
					t.Errorf("expected refresh token length 32, got %d", dL)
				}
				if !chars.StringHasFunc(refreshToken, chars.IsBase32) {
					t.Errorf("failed to decode refresh token (likely not base32 or else): %v", err)
				}
				if len(tokenResponse) > 1 {
					t.Errorf("expected 1 obj in token response, got %d", len(tokenResponse))
				}
				return
			}
			if strings.TrimSpace(string(b)) != tt.expectedResponse {
				t.Errorf("expected response body %s, got %s", tt.expectedResponse, b)
			}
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
		name             string
		requestType      string
		header           http.Header
		payload          string
		expectedStatus   int
		expectedResponse string
		stubErr          error
	}{
		{
			name:           "valid request 1",
			requestType:    http.MethodPost,
			header:         http.Header{"Content-Type": {"application/json"}},
			payload:        testutil.ToJSON(testutil.UserSevenKevins.LoginByEmail()),
			expectedStatus: http.StatusOK,
		},
		{
			name:             "invalid request -> wrong Content-Type",
			requestType:      http.MethodPost,
			header:           http.Header{"Content-Type": {"application/xml"}},
			payload:          testutil.ToJSON(testutil.UserSevenKevins.LoginByEmail()),
			expectedStatus:   http.StatusBadRequest,
			expectedResponse: ErrInvalidRequestType.Error(),
		},
		{
			name:             "invalid request -> wrong request type",
			requestType:      http.MethodGet,
			header:           http.Header{"Content-Type": {"application/json"}},
			payload:          testutil.ToJSON(testutil.UserSevenKevins.LoginByEmail()),
			expectedStatus:   http.StatusMethodNotAllowed,
			expectedResponse: ErrInvalidRequestType.Error(),
		},
		{
			name:             "invalid payload -> no payload",
			requestType:      http.MethodPost,
			header:           http.Header{"Content-Type": {"application/json"}},
			payload:          "",
			expectedStatus:   http.StatusBadRequest,
			expectedResponse: ErrInvalidPayload.Error(),
		},
		{
			name:             "invalid payload -> bad password",
			requestType:      http.MethodPost,
			header:           http.Header{"Content-Type": {"application/json"}},
			payload:          testutil.ToJSON(badPassword),
			expectedStatus:   http.StatusBadRequest,
			expectedResponse: db.ErrInvalidPassword.Error(),
		},
		{
			name:             "invalid payload -> bad email",
			requestType:      http.MethodPost,
			header:           http.Header{"Content-Type": {"application/json"}},
			payload:          testutil.ToJSON(badEmail),
			expectedStatus:   http.StatusBadRequest,
			expectedResponse: db.ErrInvalidEmail.Error(),
		},
		{
			name:             "invalid payload -> bad username",
			requestType:      http.MethodPost,
			header:           http.Header{"Content-Type": {"application/json"}},
			payload:          testutil.ToJSON(badUsername),
			expectedStatus:   http.StatusBadRequest,
			expectedResponse: db.ErrInvalidUsername.Error(),
		},
		{
			name:        "invalid payload -> email and username passed",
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
		{
			name:             "valid payload with matching account -> incorrect password",
			requestType:      http.MethodPost,
			header:           http.Header{"Content-Type": {"application/json"}},
			payload:          testutil.ToJSON(wrongPassword),
			expectedStatus:   http.StatusUnauthorized,
			expectedResponse: db.ErrInvalidLogin.Error(),
		},
		{
			name:             "valid payload -> non-matching email",
			requestType:      http.MethodPost,
			header:           http.Header{"Content-Type": {"application/json"}},
			payload:          testutil.ToJSON(testutil.UserSevenKevins.LoginByEmail()),
			expectedStatus:   http.StatusNotFound,
			expectedResponse: db.ErrEmailDoesNotExist.Error(),
			stubErr:          db.ErrEmailDoesNotExist,
		},
		{
			name:             "valid payload -> non-matching username",
			requestType:      http.MethodPost,
			header:           http.Header{"Content-Type": {"application/json"}},
			payload:          testutil.ToJSON(testutil.UserSevenKevins.LoginByUsername()),
			expectedStatus:   http.StatusNotFound,
			expectedResponse: db.ErrUsernameDoesNotExist.Error(),
			stubErr:          db.ErrUsernameDoesNotExist,
		},
		{
			name:        "invalid payload -> missing fields",
			requestType: http.MethodPost,
			header:      http.Header{"Content-Type": {"application/json"}},
			payload: testutil.ToJSON(map[string]any{
				"email": testutil.UserSevenKevins.Email,
			}),
			expectedStatus:   http.StatusBadRequest,
			expectedResponse: ErrInvalidPayload.Error(),
		},
		{
			name:        "invalid payload -> extra fields",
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
		{
			name:        "invalid request -> completely missing headers",
			requestType: http.MethodPost,
			header:      http.Header{},
			payload: testutil.ToJSON(map[string]any{
				"Username": testutil.UserSevenKevins.Username,
			}),
			expectedStatus:   http.StatusBadRequest,
			expectedResponse: ErrInvalidRequestType.Error(),
		},
		{
			name:             "invalid payload -> empty json object",
			requestType:      http.MethodPost,
			header:           http.Header{"Content-Type": {"application/json"}},
			payload:          `{}`,
			expectedStatus:   http.StatusBadRequest,
			expectedResponse: ErrInvalidPayload.Error(),
		},
		{
			name:             "invalid payload -> malformed json",
			requestType:      http.MethodPost,
			header:           http.Header{"Content-Type": {"application/json"}},
			payload:          `{"Email":`,
			expectedStatus:   http.StatusBadRequest,
			expectedResponse: ErrInvalidPayload.Error(),
		},
		{
			name:             "valid payload -> failed to login",
			requestType:      http.MethodPost,
			header:           http.Header{"Content-Type": {"application/json"}},
			payload:          testutil.ToJSON(testutil.UserSevenKevins.LoginByEmail()),
			expectedStatus:   http.StatusInternalServerError,
			expectedResponse: db.ErrFailedToLogin.Error(),
			stubErr:          db.ErrFailedToLogin,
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
			req := httptest.NewRequest(tt.requestType, "/", strings.NewReader(tt.payload))
			req.Header = tt.header
			w := httptest.NewRecorder()
			a.login(w, req)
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
					return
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
				if dL, err := base64.StdEncoding.DecodeString(refreshToken); len(dL) != 32 {
					if err != nil {
						t.Fatalf("failed to decode refresh token: %v", err)
					}
					t.Errorf("expected refresh token length 32, got %d", dL)
				}
				if !chars.StringHasFunc(refreshToken, chars.IsBase32) {
					t.Errorf("failed to decode refresh token (likely not base32 or else): %v", err)
				}
				if len(tokenResponse) > 1 {
					t.Errorf("expected 1 obj in token response, got %d", len(tokenResponse))
				}
				return
			}
			if strings.TrimSpace(string(b)) != tt.expectedResponse {
				t.Errorf("expected response body %s, got %s", tt.expectedResponse, b)
			}
		})
	}
}
