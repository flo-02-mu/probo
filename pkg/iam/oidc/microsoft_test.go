// Copyright (c) 2026 Probo Inc <hello@probo.com>.
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in
// all copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.

package oidc

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.gearno.de/kit/log"
	"go.probo.inc/probo/pkg/coredata"
)

const (
	testTenantID      = "11111111-2222-4333-8444-aaaaaaaaaaaa"
	testOtherTenantID = "22222222-3333-4444-8555-bbbbbbbbbbbb"
	testThirdTenantID = "33333333-4444-4555-8666-cccccccccccc"

	testKeyID = "test-key"
	testNonce = "test-nonce"
)

// signMicrosoftIDToken returns an RS256 ID token and caches its public key
// under the provider's JWKS URL, so verification needs no network.
func signMicrosoftIDToken(t *testing.T, s *Service, claims map[string]any) string {
	t.Helper()

	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	exponent := binary.BigEndian.AppendUint32(nil, uint32(privateKey.E))

	s.jwksCache[s.providers[coredata.OIDCProviderMicrosoft].jwksURL] = &jwksEntry{
		keys: []jwk{{
			Kty: "RSA",
			Kid: testKeyID,
			N:   base64.RawURLEncoding.EncodeToString(privateKey.N.Bytes()),
			E:   base64.RawURLEncoding.EncodeToString(exponent),
		}},
		fetchedAt: time.Now(),
	}

	header, err := json.Marshal(map[string]string{"alg": "RS256", "kid": testKeyID})
	require.NoError(t, err)

	payload, err := json.Marshal(claims)
	require.NoError(t, err)

	signedContent := base64.RawURLEncoding.EncodeToString(header) + "." +
		base64.RawURLEncoding.EncodeToString(payload)
	hash := sha256.Sum256([]byte(signedContent))

	signature, err := rsa.SignPKCS1v15(rand.Reader, privateKey, crypto.SHA256, hash[:])
	require.NoError(t, err)

	return signedContent + "." + base64.RawURLEncoding.EncodeToString(signature)
}

func microsoftClaims(tenantID string) map[string]any {
	return map[string]any{
		"iss":      "https://login.microsoftonline.com/" + tenantID + "/v2.0",
		"tid":      tenantID,
		"aud":      "microsoft-client",
		"exp":      time.Now().Add(time.Hour).Unix(),
		"nonce":    testNonce,
		"email":    "user@acme.com",
		"xms_edov": true,
	}
}

func TestParseMicrosoftTenantIDs(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		values  []string
		want    []string
		wantErr bool
	}{
		{name: "none"},
		{name: "one", values: []string{testTenantID}, want: []string{testTenantID}},
		{
			name:   "several in order",
			values: []string{testOtherTenantID, testTenantID},
			want:   []string{testOtherTenantID, testTenantID},
		},
		{
			name:   "case, spaces and duplicates",
			values: []string{" 11111111-2222-4333-8444-AAAAAAAAAAAA ", testTenantID},
			want:   []string{testTenantID},
		},
		{name: "empty entry", values: []string{""}, wantErr: true},
		{name: "alias", values: []string{"organizations"}, wantErr: true},
		{name: "domain", values: []string{"acme.onmicrosoft.com"}, wantErr: true},
		{name: "braces", values: []string{"{" + testTenantID + "}"}, wantErr: true},
		{name: "one invalid among valid", values: []string{testTenantID, "common"}, wantErr: true},
	}

	for _, tt := range tests {
		t.Run(
			tt.name,
			func(t *testing.T) {
				t.Parallel()

				got, err := parseMicrosoftTenantIDs(tt.values)
				if tt.wantErr {
					assert.Error(t, err)
					return
				}

				require.NoError(t, err)
				assert.Equal(t, tt.want, got)
			},
		)
	}
}

func TestNewService_InvalidMicrosoftTenantID(t *testing.T) {
	t.Parallel()

	_, err := NewService(
		nil,
		"https://app.probo.test",
		ProviderConfig{},
		MicrosoftProviderConfig{AllowedTenantIDs: []string{"common"}},
		log.NewLogger(),
	)

	require.Error(t, err)
	assert.Contains(t, err.Error(), "cannot parse microsoft allowed tenant ids")
}

func TestNewService_MicrosoftEndpoints(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name          string
		tenantIDs     []string
		wantAuthority string
	}{
		{name: "no restriction", wantAuthority: "common"},
		{name: "one tenant", tenantIDs: []string{testTenantID}, wantAuthority: testTenantID},
		{
			name:          "one tenant listed twice",
			tenantIDs:     []string{testTenantID, testTenantID},
			wantAuthority: testTenantID,
		},
		{
			name:          "several tenants",
			tenantIDs:     []string{testTenantID, testOtherTenantID},
			wantAuthority: "common",
		},
	}

	for _, tt := range tests {
		t.Run(
			tt.name,
			func(t *testing.T) {
				t.Parallel()

				s := newTestServiceWithTenants(t, tt.tenantIDs...)
				microsoft := s.providers[coredata.OIDCProviderMicrosoft]
				base := "https://login.microsoftonline.com/" + tt.wantAuthority

				assert.Equal(t, base+"/oauth2/v2.0/authorize", microsoft.oauth2Config.Endpoint.AuthURL)
				assert.Equal(t, base+"/oauth2/v2.0/token", microsoft.oauth2Config.Endpoint.TokenURL)
				assert.Equal(t, base+"/discovery/v2.0/keys", microsoft.jwksURL)
			},
		)
	}
}

func TestMicrosoftAllowedTenants(t *testing.T) {
	t.Parallel()

	const (
		accepted = iota
		refusedTenant
		refusedPersonal
		refusedEmail
	)

	with := func(tenantID string, key string, value any) map[string]any {
		claims := microsoftClaims(tenantID)
		claims[key] = value

		return claims
	}

	one := []string{testTenantID}
	several := []string{testTenantID, testOtherTenantID}

	tests := []struct {
		name          string
		tenantIDs     []string
		claims        map[string]any
		allowPersonal bool
		want          int
	}{
		{name: "no restriction accepts any tenant", claims: microsoftClaims(testThirdTenantID), want: accepted},
		{name: "no restriction ignores a missing tid", claims: with(testTenantID, "tid", ""), want: accepted},
		{name: "only tenant", tenantIDs: one, claims: microsoftClaims(testTenantID), want: accepted},
		{name: "second listed tenant", tenantIDs: several, claims: microsoftClaims(testOtherTenantID), want: accepted},
		{
			name:      "configured in upper case",
			tenantIDs: []string{"11111111-2222-4333-8444-AAAAAAAAAAAA"},
			claims:    microsoftClaims(testTenantID),
			want:      accepted,
		},
		{name: "unlisted tenant with one allowed", tenantIDs: one, claims: microsoftClaims(testOtherTenantID), want: refusedTenant},
		{name: "unlisted tenant with several allowed", tenantIDs: several, claims: microsoftClaims(testThirdTenantID), want: refusedTenant},
		{name: "missing tid", tenantIDs: one, claims: with(testTenantID, "tid", ""), want: refusedTenant},
		{
			name:      "listed tid with unlisted issuer",
			tenantIDs: one,
			claims:    with(testTenantID, "iss", "https://login.microsoftonline.com/"+testThirdTenantID+"/v2.0"),
			want:      refusedTenant,
		},
		{
			name:      "listed issuer with another listed tid",
			tenantIDs: several,
			claims:    with(testTenantID, "tid", testOtherTenantID),
			want:      refusedTenant,
		},
		{
			name:      "issuer with an extra path segment",
			tenantIDs: one,
			claims:    with(testTenantID, "iss", "https://login.microsoftonline.com/"+testThirdTenantID+"/"+testTenantID+"/v2.0"),
			want:      refusedTenant,
		},
		{
			name:      "domain ownership still required",
			tenantIDs: one,
			claims:    with(testTenantID, "xms_edov", false),
			want:      refusedEmail,
		},
		{
			name:      "personal account on the console",
			tenantIDs: one,
			claims:    microsoftClaims(microsoftConsumerTenantID),
			want:      refusedPersonal,
		},
		{
			name:          "unlisted personal account on a portal",
			tenantIDs:     one,
			claims:        microsoftClaims(microsoftConsumerTenantID),
			allowPersonal: true,
			want:          refusedTenant,
		},
		{
			name:          "listed personal account on a portal",
			tenantIDs:     []string{testTenantID, microsoftConsumerTenantID},
			claims:        microsoftClaims(microsoftConsumerTenantID),
			allowPersonal: true,
			want:          accepted,
		},
		{
			name:      "listed personal account on the console",
			tenantIDs: []string{testTenantID, microsoftConsumerTenantID},
			claims:    microsoftClaims(microsoftConsumerTenantID),
			want:      refusedPersonal,
		},
		{
			name:          "unlisted work tenant on a portal",
			tenantIDs:     one,
			claims:        microsoftClaims(testOtherTenantID),
			allowPersonal: true,
			want:          refusedTenant,
		},
	}

	for _, tt := range tests {
		t.Run(
			tt.name,
			func(t *testing.T) {
				t.Parallel()

				s := newTestServiceWithTenants(t, tt.tenantIDs...)
				info := s.providers[coredata.OIDCProviderMicrosoft]

				claims, err := s.verifyAndParseIDToken(
					t.Context(),
					info,
					signMicrosoftIDToken(t, s, tt.claims),
					testNonce,
				)
				require.NoError(t, err)

				err = validateIDTokenClaims(info, claims, tt.allowPersonal)

				switch tt.want {
				case accepted:
					assert.NoError(t, err)
				case refusedTenant:
					_, ok := errors.AsType[*ErrTenantNotAllowed](err)
					assert.True(t, ok, "got %T: %v", err, err)
				case refusedPersonal:
					_, ok := errors.AsType[*ErrPersonalAccountNotAllowed](err)
					assert.True(t, ok, "got %T: %v", err, err)
				case refusedEmail:
					_, ok := errors.AsType[*ErrEmailNotVerified](err)
					assert.True(t, ok, "got %T: %v", err, err)
				}
			},
		)
	}
}
