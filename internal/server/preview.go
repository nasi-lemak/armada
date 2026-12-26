package server

import (
	"cmp"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sort"
	"strings"

	"github.com/nasi-lemak/armada/internal/api"
	"github.com/nasi-lemak/armada/internal/rollout"
	"github.com/nasi-lemak/armada/internal/store"
)

// The rollout preview answers "who would this deployment update?" before
// it exists, with the same rules the server uses when devices check in:
// each device the selector matches either gets the update, gets it later
// (offline, or in a maintenance window that pauses updates), or never
// does, and why.

// previewDeviceLimit caps the devices listed; the counts cover all of them.
const previewDeviceLimit = 2000

func (s *Server) handlePreviewDeployment(w http.ResponseWriter, r *http.Request) {
	var req api.CreateDeploymentRequest
	if !readJSON(w, r, &req) {
		return
	}
	if !s.groupExists(w, r, req.Selector) {
		return
	}
	p, err := s.previewDeployment(r, req)
	var ve validationError
	switch {
	case errors.As(err, &ve):
		writeError(w, http.StatusBadRequest, ve.Error())
	case errors.Is(err, store.ErrNotFound):
		writeError(w, http.StatusBadRequest, "release not found")
	case err != nil:
		s.internalError(w, err)
	default:
		writeJSON(w, http.StatusOK, p)
	}
}

func (s *Server) previewDeployment(r *http.Request, req api.CreateDeploymentRequest) (*api.DeploymentPreview, error) {
	ctx := r.Context()
	rel, strat, err := s.deploymentPlan(ctx, req)
	if err != nil {
		return nil, err
	}
	devices, err := s.store.ListDevices(ctx)
	if err != nil {
		return nil, err
	}
	apps, err := s.store.ListApps(ctx)
	if err != nil {
		return nil, err
	}
	androidApps := map[string]bool{}
	for _, a := range apps {
		androidApps[a.Package] = true
	}
	now := s.now()
	mn, err := s.activeMaintenance(ctx, now)
	if err != nil {
		return nil, err
	}
	active, err := s.store.ActiveDeployments(ctx)
	if err != nil {
		return nil, err
	}

	p := &api.DeploymentPreview{Package: rel.Package, Version: rel.Version, FirstStagePercent: strat.Stages[0], Devices: []api.PreviewDevice{}}
	freezes, err := s.activeFreezes(ctx, now)
	if err != nil {
		return nil, err
	}
	failed, err := s.store.FailedOnDevices(ctx, rel.ID)
	if err != nil {
		return nil, err
	}
	pc := previewChecks{rel: rel, strat: strat, freezes: freezes, failed: failed}
	customers := map[string]int{}
	sel := req.Selector
	p.WholeFleet = len(sel.Labels) == 0 && len(sel.DeviceIDs) == 0 && sel.Channel == "" && sel.Group == ""
	replaced := map[string]int{} // other deployments of the package -> devices they'd lose
	for _, d := range devices {
		if !rollout.Matches(req.Selector, d) {
			continue
		}
		p.Matched++
		s.decorate(d)
		pd := api.PreviewDevice{ID: d.ID, Name: d.Name, Installed: d.Packages[rel.Package]}
		pd.Outcome, pd.Reason = previewOutcome(rel, strat, d, androidApps, mn)
		switch pd.Outcome {
		case api.PreviewUpdate:
			p.Update++
		case api.PreviewLater:
			p.Later++
		default:
			p.Skip++
		}
		if pd.Outcome != api.PreviewSkip {
			pc.device(d)
			customers[d.Labels[s.cfg.CustomerLabel]]++
			for _, o := range active {
				if o.Package == rel.Package && rollout.Matches(o.Selector, d) {
					replaced[o.Name]++
				}
			}
		}
		if len(p.Devices) < previewDeviceLimit {
			p.Devices = append(p.Devices, pd)
		}
	}
	order := map[string]int{api.PreviewUpdate: 0, api.PreviewLater: 1, api.PreviewSkip: 2}
	sort.SliceStable(p.Devices, func(i, j int) bool {
		a, b := p.Devices[i], p.Devices[j]
		if order[a.Outcome] != order[b.Outcome] {
			return order[a.Outcome] < order[b.Outcome]
		}
		return a.Name < b.Name
	})
	reach := p.Update + p.Later
	p.FirstStage = (reach*strat.Stages[0] + 99) / 100
	if len(strat.Stages) > 1 {
		// Each stage is widened to hold at least MinStageDevices devices.
		p.FirstStage = max(p.FirstStage, min(rollout.MinStageDevices(strat), reach))
	}

	// What else to know before starting it.
	if p.Matched == 0 {
		p.Notes = append(p.Notes, "No device matches the selector.")
	} else if reach == 0 {
		p.Notes = append(p.Notes, "None of the matching devices would install it.")
	}
	if strat.StartAt != nil && strat.StartAt.After(now) {
		p.Notes = append(p.Notes, "It would start at "+strat.StartAt.UTC().Format("2006-01-02 15:04 MST")+".")
	} else if !rollout.WindowOpen(strat, now) {
		p.Notes = append(p.Notes, "Its rollout window is closed now: devices get it once the window opens.")
	}
	if s.cfg.RolloutApproval != "" && strat.Stages[0] > s.cfg.UnapprovedMaxPercent {
		p.NeedsApproval = true
		p.Notes = append(p.Notes, fmt.Sprintf("Someone else must approve it before anything installs: the first stage (%d%%) is above the %d%% allowed without approval.",
			strat.Stages[0], s.cfg.UnapprovedMaxPercent))
	}
	var names []string
	for n := range replaced {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		p.Notes = append(p.Notes, fmt.Sprintf("It takes over from %q, which still targets %d of these devices: as each device reaches its stage, this one decides its %s version.",
			n, replaced[n], rel.Package))
	}
	p.Checks = pc.result(reach)
	if s.cfg.CustomerLabel != "" && reach > 0 {
		for c, n := range customers {
			p.Customers = append(p.Customers, api.PreviewCustomer{Customer: c, Devices: n})
		}
		slices.SortFunc(p.Customers, func(a, b api.PreviewCustomer) int {
			return cmp.Or(b.Devices-a.Devices, strings.Compare(a.Customer, b.Customer))
		})
	}
	return p, nil
}

// previewChecks collects what is worth a look before a rollout starts, for
// the devices that would get it.
type previewChecks struct {
	rel     *api.Release
	strat   api.Strategy
	freezes freezesNow
	failed  map[string]string // device -> how this release failed on it before

	frozen, full, critical, again []string // device names
	freeze                        *api.RolloutFreeze
	failure                       string
}

func (c *previewChecks) device(d *api.Device) {
	if f := c.freezes.covering(d); f != nil {
		c.frozen = append(c.frozen, d.Name)
		c.freeze = f
	}
	// The download is stored next to what is installed, then unpacked.
	if m := d.Metrics; m.DiskTotalBytes > 0 && c.rel.Size > 0 && m.DiskFreeBytes < 2*uint64(c.rel.Size) {
		c.full = append(c.full, d.Name)
	}
	if d.Health == api.HealthCritical {
		c.critical = append(c.critical, d.Name)
	}
	if msg, ok := c.failed[d.ID]; ok {
		c.again = append(c.again, d.Name)
		c.failure = cmp.Or(msg, c.failure)
	}
}

func (c *previewChecks) result(reach int) []api.PreviewCheck {
	out := []api.PreviewCheck{}
	add := func(severity, title, detail string, names []string) {
		slices.Sort(names)
		out = append(out, api.PreviewCheck{Severity: severity, Title: title, Detail: detail, Count: len(names), DeviceNames: names[:min(len(names), 20)]})
	}
	if reach == 0 {
		return out
	}
	if n := len(c.again); n > 0 {
		sev := api.AttentionWarning
		if n*2 >= reach {
			sev = api.AttentionCritical
		}
		detail := "The new rollout tries again. Check first that what went wrong is fixed."
		if c.failure != "" {
			detail = "Last time: " + strings.TrimSuffix(truncate(c.failure, 200), ".") + ". " + detail
		}
		add(sev, fmt.Sprintf("%s %s already failed on %d of these devices", c.rel.Package, c.rel.Version, n), detail, c.again)
	}
	if n := len(c.full); n > 0 {
		add(api.AttentionWarning, plural(n, "device")+" may not have room", "Less free disk space than twice the size of the download; the install may fail there.", c.full)
	}
	if n := len(c.frozen); n > 0 {
		add(api.AttentionWarning, fmt.Sprintf("%s frozen: they get nothing until the freeze is lifted", countOf(n, "device is", "devices are")), freezeText(c.freeze), c.frozen)
	}
	if n := len(c.critical); n > 0 {
		add(api.AttentionWarning, countOf(n, "device has", "devices have")+" a critical health problem now",
			"An update may fail there for reasons that aren't its own, and count towards the failure limit.", c.critical)
	}
	if c.strat.Stages[0] == 100 && reach > 1 {
		add(api.AttentionWarning, "Every device gets it at once", "There is no smaller first stage to notice a problem on. Start with a few, for example 5,25,50,100.", nil)
	}
	if c.strat.MaxFailureRate >= 1 && reach > 1 {
		add(api.AttentionWarning, "It doesn't stop by itself when updates fail", "No failure rate pauses it.", nil)
	}
	if c.strat.ObserveSeconds == 0 && len(c.strat.Stages) > 1 && c.strat.AutoAdvance {
		add(api.AttentionInfo, "A device counts as good as soon as it reports success", "An app that crashes a minute later isn't noticed. Watching each device for some minutes finds that before the next stage.", nil)
	}
	return out
}

// previewOutcome is what a new deployment would do for one device. It
// mirrors decideUpdate and rollout.Decide for a deployment with no progress
// recorded yet.
func previewOutcome(rel *api.Release, strat api.Strategy, d *api.Device, androidApps map[string]bool, mn *maintenanceNow) (string, string) {
	if why := releaseUnfit(rel, d, androidApps); why != "" {
		return api.PreviewSkip, why
	}
	if !rollout.PlatformMatches(rel, d) {
		want := strings.Trim(rel.OS+"/"+rel.Arch, "/")
		return api.PreviewSkip, fmt.Sprintf("built for %s, the device is %s/%s", want, d.Info.OS, d.Info.Arch)
	}
	installed := d.Packages[rel.Package]
	if installed == rel.Version {
		return api.PreviewSkip, "already on " + rel.Version
	}
	if !strat.AllowDowngrade && installed != "" && rollout.Compare(rel.Version, installed) < 0 {
		return api.PreviewSkip, "runs a newer version (" + installed + "); allow downgrades to install it"
	}
	if !d.GetsUpdates() {
		return api.PreviewSkip, lifecycleWord(d.Lifecycle) + ": no updates"
	}
	if i := mn.info(d); i != nil && i.Update {
		why := "in maintenance (" + i.Name + ")"
		if i.Until != nil {
			why += " until " + i.Until.UTC().Format("2006-01-02 15:04 MST")
		}
		return api.PreviewLater, why
	}
	switch d.Status {
	case api.DeviceUnknown:
		return api.PreviewLater, "not heard from since the server was away; gets it when it checks in"
	case api.DeviceOffline:
		return api.PreviewLater, "offline; gets it when it checks in"
	}
	if installed == "" {
		return api.PreviewUpdate, "installs " + rel.Version
	}
	return api.PreviewUpdate, installed + " → " + rel.Version
}

// lifecycleWord describes a lifecycle state in a sentence.
func lifecycleWord(l string) string {
	switch l {
	case api.LifecycleRepair:
		return "in repair"
	case api.LifecycleRetired:
		return "retired"
	case api.LifecycleSpare:
		return "a spare"
	}
	return "in service"
}
