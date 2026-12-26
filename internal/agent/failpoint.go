package agent

import "sync/atomic"

// Failpoints: named places in the update path where tests inject a fault,
// an error or a simulated crash, to check what the agent recovers to. In
// production no hook is set and fault returns nil.
//
//	stage             artifact moved into the package directory
//	install           before the install command
//	installed         install command succeeded, before the health check
//	record            before saving the installed record
//	reboot            pending reboot saved, before rebooting
//	reboot-finish     after a reboot, before saving the outcome
//	rollback          before the rollback command
//	selfupdate-staged new agent binary copied into its slot
//	selfupdate-pending pending self-update saved, before asking the supervisor
//	selfupdate-swap    without a supervisor: update saved, before replacing this binary
//	selfupdate-swapped without a supervisor: binary replaced, before restarting into it
var faultHook atomic.Pointer[func(point string) error]

// fault runs the test hook for a failpoint, if any.
func fault(point string) error {
	if h := faultHook.Load(); h != nil {
		return (*h)(point)
	}
	return nil
}
