package relay

import (
	"github.com/MBombeck/healthlog-push/internal/logx"
)

// moveRetentionLocked moves the day the retention counts to on, once per daily run.
//
// Everything the retention deletes is counted in days, and bindings are in no backup. A clock that is wrong by
// weeks, on a host that started before its time was set, would delete them all in one run. So the retention
// has a day of its own. On a relay that runs, it is today. When the clock has moved by anything but one day
// since the last daily run, it stays where it was, and from then on it gains one day per daily run until it is
// today again. The same holds after the relay was off for longer: the days it missed do not count at once.
func (r *Relay) moveRetentionLocked(today int) {
	c := &r.control
	switch moved := today - c.DailyDay; {
	case c.DailyDay == 0: // the first daily run on this store
		c.RetentionDay = today
	case moved == 0:
		return
	case moved == 1:
		c.RetentionDay = min(today, c.RetentionDay+2)
	default:
		logx.Alert("relay.clock_jumped", logx.Int(logx.KValue, int64(moved)))
	}
	c.DailyDay = today
	r.persist(r.saveControl())
}

// retentionDayLocked is the day to count to: never one the clock has not reached, nor, before the first daily
// run, any other than today.
func (r *Relay) retentionDayLocked(today int) int {
	if r.control.RetentionDay == 0 {
		return today
	}
	return min(today, r.control.RetentionDay)
}
