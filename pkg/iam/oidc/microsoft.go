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
	"fmt"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"

	"golang.org/x/oauth2"
)

const (
	microsoftLoginHost = "login.microsoftonline.com"

	// microsoftCommonAuthority accepts accounts from any Microsoft tenant.
	microsoftCommonAuthority = "common"

	microsoftConsumerTenantID = "9188040d-6c67-4c5b-b112-36a304b66dad"
)

var microsoftTenantIDPattern = regexp.MustCompile(
	`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`,
)

// parseMicrosoftTenantIDs normalizes the configured tenant IDs. Only GUIDs are
// accepted: ID tokens identify a tenant by GUID, so a domain name or an alias
// such as "organizations" would never match.
func parseMicrosoftTenantIDs(values []string) ([]string, error) {
	var tenantIDs []string

	for _, value := range values {
		tenantID := strings.ToLower(strings.TrimSpace(value))
		if !microsoftTenantIDPattern.MatchString(tenantID) {
			return nil, fmt.Errorf("invalid tenant id %q: must be a GUID", value)
		}

		if !slices.Contains(tenantIDs, tenantID) {
			tenantIDs = append(tenantIDs, tenantID)
		}
	}

	return tenantIDs, nil
}

// microsoftAuthority returns the tenant segment of the Microsoft sign-in URLs.
// A single allowed tenant uses its own endpoints, which also work with a
// single-tenant app registration. They cannot serve several tenants.
func microsoftAuthority(allowedTenantIDs []string) string {
	if len(allowedTenantIDs) == 1 {
		return allowedTenantIDs[0]
	}

	return microsoftCommonAuthority
}

func microsoftURL(elem ...string) string {
	u := url.URL{
		Scheme: "https",
		Host:   microsoftLoginHost,
		Path:   path.Join(append([]string{"/"}, elem...)...),
	}

	return u.String()
}

func microsoftEndpoint(authority string) oauth2.Endpoint {
	return oauth2.Endpoint{
		AuthURL:   microsoftURL(authority, "oauth2/v2.0/authorize"),
		TokenURL:  microsoftURL(authority, "oauth2/v2.0/token"),
		AuthStyle: oauth2.AuthStyleInParams,
	}
}

func microsoftJWKSURL(authority string) string {
	return microsoftURL(authority, "discovery/v2.0/keys")
}

func microsoftIssuer(tenantID string) string {
	return microsoftURL(tenantID, "v2.0")
}

// isFromAllowedTenant reports whether the "tid" claim names an allowed tenant
// and the issuer is that same tenant.
func isFromAllowedTenant(allowedTenantIDs []string, claims *idTokenClaims) bool {
	return slices.Contains(allowedTenantIDs, claims.TenantID) &&
		claims.Issuer == microsoftIssuer(claims.TenantID)
}
