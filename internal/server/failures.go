package server

import (
	"regexp"
	"sort"
	"strings"

	"github.com/nasi-lemak/armada/internal/api"
)

// maxFailureGroups and maxGroupDevices bound a deployment's failure
// summary: past that it is no longer a summary.
const (
	maxFailureGroups = 20
	maxGroupDevices  = 20
)

// What differs between two devices failing for the same reason. Order
// matters: URLs before addresses before plain numbers.
var failureNoise = []struct {
	re   *regexp.Regexp
	with string
}{
	{regexp.MustCompile(`[a-z][a-z0-9+.-]*://[^\s"']+`), "<url>"},
	{regexp.MustCompile(`\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b`), "<id>"},
	{regexp.MustCompile(`\[[0-9a-fA-F:]*:[0-9a-fA-F:]*\](:\d+)?`), "<addr>"},
	{regexp.MustCompile(`\b\d{1,3}(\.\d{1,3}){3}(:\d+)?\b`), "<addr>"},
	{regexp.MustCompile(`\b(dev|rel|dep|act)_[A-Za-z0-9]+\b`), "<id>"},
	{regexp.MustCompile(`\b\d+(\.\d+)*`), "N"},
}

// hexWord is a run of hex digits; it is noise (a hash, a key) when it is
// long and mixes digits and letters.
var hexWord = regexp.MustCompile(`\b[0-9a-fA-F]{6,}\b`)

func isHexNoise(w string) bool {
	return strings.ContainsAny(w, "0123456789") && strings.ContainsAny(w, "abcdefABCDEF")
}

// failureReason is msg with the parts that differ per device taken out.
func failureReason(msg string) string {
	msg = strings.TrimSpace(msg)
	if msg == "" {
		return "(no message)"
	}
	for i, n := range failureNoise {
		if i == len(failureNoise)-1 { // before plain numbers
			msg = hexWord.ReplaceAllStringFunc(msg, func(w string) string {
				if isHexNoise(w) {
					return "<hex>"
				}
				return w
			})
		}
		msg = n.re.ReplaceAllString(msg, n.with)
	}
	if len(msg) > 300 {
		msg = msg[:300] + "…"
	}
	return msg
}

// failureGroups groups a deployment's failed and rolled-back updates by
// reason, largest group first. devs looks up a device (nil when gone);
// label is the customer label ("" for none).
func failureGroups(updates []*api.DeviceUpdate, devs func(string) *api.Device, label string) []api.FailureGroup {
	byReason := map[string]*api.FailureGroup{}
	var order []*api.FailureGroup
	for _, u := range updates {
		if u.Status != api.UpdateFailed && u.Status != api.UpdateRolledBack {
			continue
		}
		reason := failureReason(u.Message)
		g := byReason[reason]
		if g == nil {
			g = &api.FailureGroup{Reason: reason, Example: u.Message, Statuses: map[string]int{},
				FromVersions: map[string]int{}, Platforms: map[string]int{}}
			if label != "" {
				g.Customers = map[string]int{}
			}
			byReason[reason] = g
			order = append(order, g)
		}
		g.Count++
		g.Statuses[u.Status]++
		g.FromVersions[u.FromVersion]++
		if d := devs(u.DeviceID); d != nil {
			g.Platforms[d.Info.OS+"/"+d.Info.Arch]++
			if label != "" {
				g.Customers[d.Labels[label]]++
			}
		}
		if u.UpdatedAt.After(g.LastAt) {
			g.LastAt, g.Example = u.UpdatedAt, u.Message
		}
		g.Devices = append(g.Devices, u.DeviceID)
	}
	sort.SliceStable(order, func(i, j int) bool {
		if order[i].Count != order[j].Count {
			return order[i].Count > order[j].Count
		}
		return order[i].LastAt.After(order[j].LastAt)
	})
	if len(order) > maxFailureGroups {
		order = order[:maxFailureGroups]
	}
	out := make([]api.FailureGroup, len(order))
	for i, g := range order {
		if len(g.Devices) > maxGroupDevices {
			g.Devices = g.Devices[:maxGroupDevices]
		}
		out[i] = *g
	}
	return out
}
