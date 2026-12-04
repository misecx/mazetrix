// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.
//go:build !unix

package core

import "runtime/metrics"

func processCPUSeconds() float64 {
	samples := []metrics.Sample{{Name: "/cpu/classes/total:cpu-seconds"}}
	metrics.Read(samples)
	if samples[0].Value.Kind() == metrics.KindFloat64 {
		return samples[0].Value.Float64()
	}
	return 0
}
