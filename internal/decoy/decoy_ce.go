// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package decoy

import (
	"context"
	"net/url"

	"github.com/misecx/mazetrix/internal/core"
)

type enterpriseDecoyState struct{}

func (d *Decoys) initEnterpriseState() {}

func (d *Decoys) SetDNSCanaryHostFunc(func(string, string) string) {}

func (d *Decoys) dnsCanaryOrDomainHost(_, role string) string {
	return role + "." + d.domain()
}

func (d *Decoys) serveEnterpriseInteractive(context.Context, *core.Session, string, string, url.Values, url.Values, DecoyReqMeta, bool) (Answer, bool) {
	return Answer{}, false
}
