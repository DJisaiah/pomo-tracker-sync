package db_test

import (
	"context"
	"encoding/hex"
	"testing"

	"github.com/DJisaiah/pomotracker-sync/internal/db"
	"github.com/DJisaiah/pomotracker-sync/internal/testutil"
)

func TestSessions(t *testing.T) {
	si, err := testutil.GetDBInstance()
	if err != nil {
		t.Fatalf("failed to get server instance: %v", err)
	}
	defer si.Terminate()

	dc, err := testutil.NewDummyCrypt(aesMasterKey, hashMasterKey)
	if err != nil {
		t.Fatalf("failed to create dummy crypt: %v", err)
	}

	tests := []struct {
		name string
		test func(t *testing.T, dbI *testutil.DBInstance, dc *testutil.DummyCrypt)
	}{
		{
			name: "Fetch Crypt By Refresh Token",
			test: TestfetchCryptByEmail,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) { tt.test(t, &si, &dc) })
	}
}

func TestfetchCryptByRefreshToken(t *testing.T, dbI *testutil.DBInstance, dc *testutil.DummyCrypt) {
	t.Cleanup(func() {
		if err := dbI.ClearTables(); err != nil {
			t.Fatalf("failed to clear tables for fetching crypt by refresh token: %v", err)
		}
	})

	tests := []struct {
		name         string
		initQry      string
		login        db.LoginConfig
		refreshToken string
		fetchErr     bool
		verifyErr    error
	}{
		{
			/*
				 * u1: pwd -> password1p2 email -> djisaiah_dev@hotmail.com
					* aesgcm nonce: 01bb6334ff3af04dd7ba8c65
			*/
			name: "Valid fetch by email 1",
			initQry: `
				INSERT INTO users(
					user_uuid,
					username,
					encrypted_email,
					email_blind_index,
					password_hash,
					password_salt,
					student,
					left_handed
				)
				VALUES (
					'01a2609260ef71c0bd5460396c0aa37b',
					'freakbob',
					'\x01bb6334ff3af04dd7ba8c659f477e50f2da05ac29568a24d3b05d7f8740b97be6b811a77976da46109ecb69bef611f259fcdaa4',
					'\x51a9e9d675545ba0ef31fa504b325f651e0a088e77ca30d5d38e01aae6edc9db',
					'\x4c21fccc47a1fc63a0bcd82d3861c5dba175e1ab23c952b0b80a542e9c31eea1',
					'\x82d390b977b7b04a3e652414ab37e22b',
					true,
					false
				);
				INSERT INTO sessions(
					user_uuid,
					token_hash,
					expires_at
				)
				VALUES (
					'01a2609260ef71c0bd5460396c0aa37b',
					'\x4c21fccc47a1fc63a0bcd82d3861c5dba175e1ab23c952b0b80a542e9c31eea1',
					NOW() + INTERVAL '1 hour'
				`,
			login: db.LoginConfig{
				Email:      "djisaiah_dev@hotmail.com",
				Username:   "freakbob",
				Password:   "password1p2",
				Student:    true,
				LeftHanded: false,
			},
			fetchErr:     false,
			refreshToken: "4c21fccc47a1fc63a0bcd82d3861c5dba175e1ab23c952b0b80a542e9c31eea1",
			verifyErr:    nil,
		},
		{
			/*
				 * u2: pwd -> shoutoutkevinmansoinspirational email -> sevenkevins@gmail.com
					* aesgcm nonce: 2b1a2212f5b7516a32640ce0
			*/
			name: "Valid fetch by email 2",
			initQry: `
				INSERT INTO users(
					user_uuid,
					username,
					encrypted_email,
					email_blind_index,
					password_hash,
					password_salt,
					student,
					left_handed
				)
				VALUES (
					'01a25b6fdea4776c8cb630413b0af783',
					'sevenkevins',
					'\x2b1a2212f5b7516a32640ce0519fdcfcc2c594dc44ea6331d1e45c28a9d48ed23eb61c119f22e18e89aee4b1512d928ec1',
					'\x3233386357b43e3ac10f43c96adc63293ef4bd37dc8bb9ecc303b486b99a3086',
					'\x961da1892e8f30fd433ad6717d5b82b3eb79ea75a649d00e13705252f48d213f',
					'\x2dda10cb2a0659325a44f0f786c00cdb',
					false,
					false
				);
				INSERT INTO sessions(
					user_uuid,
					token_hash,
					expires_at
				)
				VALUES (
					'01a25b6fdea4776c8cb630413b0af783',
					'\x961da1892e8f30fd433ad6717d5b82b3eb79ea75a649d00e13705252f48d213f',
					NOW() + INTERVAL '1 hour'
				`,
			login: db.LoginConfig{
				Email:      "sevenkevins@gmail.com",
				Username:   "sevenkevins",
				Password:   "shoutoutkevinmansoinspirational",
				Student:    false,
				LeftHanded: false,
			},
			fetchErr:     false,
			refreshToken: "961da1892e8f30fd433ad6717d5b82b3eb79ea75a649d00e13705252f48d213f",
			verifyErr:    nil,
		},
		{
			name:         "No such token exists",
			initQry:      ``,
			fetchErr:     true,
			refreshToken: "0000000000000000000000000000000000000000000000000000000000000000",
			verifyErr:    nil,
		},
		{
			name:         "Empty token field",
			initQry:      ``,
			fetchErr:     true,
			refreshToken: "",
			verifyErr:    nil,
		},
		{
			name:         "SQL injection",
			initQry:      ``,
			fetchErr:     true,
			refreshToken: "961da1892e8f30fd433ad6717d5b82b3eb79ea75a649d00e13705252f48d213f' OR '1'='1",
			verifyErr:    nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := dbI.Queries.Exec(context.Background(), tt.initQry); err != nil {
				t.Fatalf("failed to insert test user for fetching crypt by refresh token: %v", err)
			}

			rt, err := hex.DecodeString(tt.refreshToken)
			if err != nil {
				t.Fatalf("failed to decode refresh token hex string: %v", err)
			}
			ac, err := dbI.Queries.FetchCryptByRefreshToken(rt)
			if err != nil && tt.fetchErr {
			} else if err == nil && tt.fetchErr {
				t.Fatalf("expected error fetching crypt by refresh token, but got none")
			} else if dc.VerifyCrypt(&ac, &tt.login) != tt.verifyErr {
				t.Fatalf("fetched crypt does not match expected values")
			}
		})
	}
}
