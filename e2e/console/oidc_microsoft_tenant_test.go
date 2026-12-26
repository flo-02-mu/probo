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

package console_test

import (
	"net/http"
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.probo.inc/probo/e2e/internal/testutil"
)

func TestOIDCLogin_MicrosoftAllowedTenants(t *testing.T) {
	t.Parallel()

	const (
		tenantID      = "11111111-2222-4333-8444-aaaaaaaaaaaa"
		otherTenantID = "22222222-3333-4444-8555-bbbbbbbbbbbb"
	)

	tests := []struct {
		name      string
		tenantIDs string
		wantPath  string
	}{
		{
			name:     "no restriction uses the common endpoint",
			wantPath: "/common/oauth2/v2.0/authorize",
		},
		{
			name:      "one tenant uses its own endpoint",
			tenantIDs: tenantID,
			wantPath:  "/" + tenantID + "/oauth2/v2.0/authorize",
		},
		{
			name:      "several tenants use the common endpoint",
			tenantIDs: tenantID + "," + otherTenantID,
			wantPath:  "/common/oauth2/v2.0/authorize",
		},
	}

	for _, tt := range tests {
		t.Run(
			tt.name,
			func(t *testing.T) {
				t.Parallel()

				env := testutil.StartIsolatedEnv(
					t,
					testutil.IsolatedEnvOptions{
						EnableOIDC:                true,
						MicrosoftAllowedTenantIDs: tt.tenantIDs,
					},
				)

				resp := getOIDC(t, newOIDCBrowser(t), env.BaseURL+"/api/connect/v1/oidc/microsoft/login")
				require.Equal(t, http.StatusFound, resp.StatusCode)

				location, err := url.Parse(resp.Header.Get("Location"))
				require.NoError(t, err)
				assert.Equal(t, "login.microsoftonline.com", location.Host)
				assert.Equal(t, tt.wantPath, location.Path)
			},
		)
	}
}
