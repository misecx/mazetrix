// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package main

import (
	"encoding/json"
	"testing"
)

func TestBenchResultSerialization(t *testing.T) {
	r := result{
		URL: "http://127.0.0.1:8080/", Conc: 8, Requests: 100, Errors: 0,
		RPS: 5000.5, P50: 0.28, P90: 0.52, P99: 1.1, P999: 2.3, Max: 3.0, Mean: 0.35, Bytes: 40960,
	}
	b, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	var dec result
	if err := json.Unmarshal(b, &dec); err != nil {
		t.Fatal(err)
	}
	if dec.Requests != 100 || dec.P50 != 0.28 || dec.Conc != 8 {
		t.Fatalf("roundtrip mismatch: %+v", dec)
	}
}
