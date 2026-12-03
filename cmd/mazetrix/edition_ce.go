// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package main

import (
	"fmt"
	"net/http"
	"time"

	"github.com/misecx/mazetrix/internal/config"
)

func doctorLicenseAndAirGapCheck(_ *config.Config, _ string) (func(), bool) {
	fmt.Println("[OK]   Community Edition runtime active (no external entitlement gate required)")
	return func() {}, false
}

func selftestPrepareAirGap(_ string) {}

func selftestUpdateAirGap(_ *config.Config) {}

func runEnterpriseTellChecks(
	_ func(string, string) (*http.Response, string, time.Duration, error),
	_ func(string, string, string, string, string, map[string]string) (*http.Response, string, time.Duration),
) []TellCheck {
	return nil
}
