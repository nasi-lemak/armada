package server

import (
	"testing"

	"github.com/nasi-lemak/armada/internal/api"
)

func TestDeviceGroups(t *testing.T) {
	_, ts := setup(t)
	enroll := func(name string, labels map[string]string) string {
		var tok api.EnrollmentToken
		call(t, ts, admin, "POST", "/api/v1/tokens", api.CreateTokenRequest{Description: name, Labels: labels}, &tok)
		var er api.EnrollResponse
		call(t, ts, "", "POST", "/api/v1/agent/enroll", api.EnrollRequest{Token: tok.Token, Name: name, Info: api.DeviceInfo{OS: "linux"}}, &er)
		return er.DeviceID
	}
	kl1 := enroll("kl-1", map[string]string{"site": "kl"})
	enroll("kl-2", map[string]string{"site": "kl"})
	pg := enroll("pg-1", map[string]string{"site": "pg"})
	members := func(id string) []string {
		var devs []api.Device
		if code := call(t, ts, admin, "GET", "/api/v1/devices?group="+id, nil, &devs); code != 200 {
			t.Fatalf("list: %d", code)
		}
		var out []string
		for _, d := range devs {
			out = append(out, d.Name)
		}
		return out
	}

	// Validation.
	if code := call(t, ts, admin, "POST", "/api/v1/groups", api.DeviceGroup{Name: "everything"}, nil); code != 400 {
		t.Errorf("group with no rule: %d", code)
	}
	var kl api.DeviceGroup
	if code := call(t, ts, admin, "POST", "/api/v1/groups", api.DeviceGroup{Name: "Kuala Lumpur", Labels: map[string]string{"site": "kl"}}, &kl); code != 201 {
		t.Fatalf("create: %d", code)
	}
	if got := members(kl.ID); len(got) != 2 {
		t.Fatalf("members: %v", got)
	}
	// Membership follows the devices.
	call(t, ts, admin, "PATCH", "/api/v1/devices/"+pg, patchDeviceRequest{SetLabels: map[string]string{"site": "kl"}}, nil)
	if got := members(kl.ID); len(got) != 3 {
		t.Fatalf("after relabel: %v", got)
	}
	var d struct{ Device api.Device }
	call(t, ts, admin, "GET", "/api/v1/devices/"+pg, nil, &d)
	if len(d.Device.Groups) != 1 || d.Device.Groups[0] != kl.ID {
		t.Errorf("device groups: %v", d.Device.Groups)
	}
	// ... and the group's definition.
	kl.Labels, kl.DeviceIDs = nil, []string{kl1}
	call(t, ts, admin, "PUT", "/api/v1/groups/"+kl.ID, kl, nil)
	if got := members(kl.ID); len(got) != 1 || got[0] != "kl-1" {
		t.Errorf("by ID: %v", got)
	}
	kl.Labels, kl.DeviceIDs = map[string]string{"site": "kl"}, nil
	call(t, ts, admin, "PUT", "/api/v1/groups/"+kl.ID, kl, nil)
	var groups []api.DeviceGroup
	call(t, ts, admin, "GET", "/api/v1/groups", nil, &groups)
	if len(groups) != 1 || groups[0].Devices != 3 {
		t.Errorf("list: %+v", groups)
	}

	// Rollouts can target a group; unknown groups are refused.
	rel := upload(t, ts, "app", "1.0.0")
	if code := call(t, ts, admin, "POST", "/api/v1/deployments", api.CreateDeploymentRequest{ReleaseID: rel.ID, Selector: api.Selector{Group: "grp_nope"}}, nil); code != 400 {
		t.Errorf("unknown group: %d", code)
	}
	var dep api.Deployment
	if code := call(t, ts, admin, "POST", "/api/v1/deployments", api.CreateDeploymentRequest{ReleaseID: rel.ID, Selector: api.Selector{Group: kl.ID}}, &dep); code != 201 {
		t.Fatalf("rollout: %d", code)
	}
	// So the group can't go while the rollout uses it.
	if code := call(t, ts, admin, "DELETE", "/api/v1/groups/"+kl.ID, nil, nil); code != 409 {
		t.Errorf("delete in use: %d", code)
	}
	call(t, ts, admin, "POST", "/api/v1/deployments/"+dep.ID+"/abort", nil, nil)
	if code := call(t, ts, admin, "DELETE", "/api/v1/groups/"+kl.ID, nil, nil); code != 204 {
		t.Errorf("delete: %d", code)
	}

	// Access is never scoped by group.
	if code := call(t, ts, admin, "POST", "/api/v1/users", api.CreateUserRequest{Email: "a@b.c", Password: "long-enough-password", Role: api.RoleViewer, Scope: api.Selector{Group: kl.ID}}, nil); code != 400 {
		t.Errorf("group scope: %d", code)
	}
}
