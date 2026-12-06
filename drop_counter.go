package tun

import (
	"sync/atomic"
	"time"

	"github.com/sagernet/sing/common/logger"
)

const dropReportInterval = time.Second

type dropCounter struct {
	total      atomic.Uint64
	reported   atomic.Uint64
	reportedAt atomic.Int64
}

func (c *dropCounter) record(dropLogger logger.Logger, prefix string, kind string) {
	total := c.total.Add(1)
	now := time.Now().UnixNano()
	previous := c.reportedAt.Load()
	if now-previous < int64(dropReportInterval) {
		return
	}
	if !c.reportedAt.CompareAndSwap(previous, now) {
		return
	}
	dropLogger.Warn(prefix, "dropped ", total-c.reported.Swap(total), " ", kind, ", ", total, " since start")
}
