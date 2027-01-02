// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package gateway

import (
	"net/http"

	"github.com/misecx/mazetrix/internal/core"
)

type enterpriseGatewayState struct{}

func (g *Gateway) EnableSelftestSandbox()                  {}
func (g *Gateway) syncLicenseHosts([]string)               {}
func (g *Gateway) isSiteEntitled() bool                    { return true }
func (g *Gateway) hasLicenseAttached() bool                { return false }
func (g *Gateway) isDomainDisallowedByLicense(string) bool { return false }
func (g *Gateway) handleBaitBeacon(http.ResponseWriter, string, string, *core.Session) bool {
	return false
}
