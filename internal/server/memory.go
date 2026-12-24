package server

import (
	"math"
	"os"
	"runtime/debug"
	"strconv"
	"strings"
)

// memoryLimit is what the Go runtime may use: GOMEMLIMIT if it's set, otherwise three quarters of the
// container's limit, which this also gives to the runtime so that it collects before the kernel
// kills the server. Zero means nothing limits it.
// ponytail: reads cgroup v2 only. On cgroup v1, set GOMEMLIMIT.
func memoryLimit() int64 {
	if l := debug.SetMemoryLimit(-1); l != math.MaxInt64 {
		return l
	}
	b, _ := os.ReadFile("/sys/fs/cgroup/memory.max")
	n, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64) // "max" when there's no limit
	if err != nil || n <= 0 {
		return 0
	}
	debug.SetMemoryLimit(n / 4 * 3)
	return n / 4 * 3
}

// memoryBudget is a share of the memory limit, and most when nothing limits memory.
func memoryBudget(limit, share, most int64) int64 {
	if limit == 0 {
		return most
	}
	return min(limit/share, most)
}

var (
	memLimit = memoryLimit()
	// Metadata being parsed at once, by the size of its body. Parsing takes several times the body.
	metaBudget = memoryBudget(memLimit, 16, maxMetaBytes)
	// Parsed npm documents kept, by npmCacheFactor times their body.
	npmCacheBudget = memoryBudget(memLimit, 4, 512<<20)
)
