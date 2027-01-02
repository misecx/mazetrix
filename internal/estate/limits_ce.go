// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package estate

const (
	// CE provides a 4 MiB lock-sharded per-Operator Stateful Causal Write-Back Ring
	// (16 shards * 16 operators * 32 records * 512 B = 4 MiB).
	writeBackOperatorsPerShard = 16
	maxWriteBackTotalBytes     = 4 << 20
	allowCrossRingWeaving      = false
)
