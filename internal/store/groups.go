package store

import (
	"context"
	"sync"

	"github.com/nasi-lemak/armada/internal/api"
)

// Device groups. The store works out each device's groups whenever it
// loads or updates one (Device.Groups), so anything that matches selectors
// against devices can use Selector.Group without knowing about groups.

type groupCache struct {
	mu     sync.Mutex
	groups []*api.DeviceGroup // nil: not loaded
	gen    uint64             // bumped when groups change
}

func (s *Store) loadGroups(ctx context.Context) []*api.DeviceGroup {
	s.groups.mu.Lock()
	gs, gen := s.groups.groups, s.groups.gen
	s.groups.mu.Unlock()
	if gs != nil {
		return gs
	}
	// Query without holding the lock (callers may hold other locks, and
	// the database has one connection).
	gs, err := listDocs[api.DeviceGroup](ctx, s, "device_groups")
	if err != nil {
		return nil // try again next time
	}
	if gs == nil {
		gs = []*api.DeviceGroup{}
	}
	s.groups.mu.Lock()
	if s.groups.gen == gen { // not changed meanwhile
		s.groups.groups = gs
	}
	s.groups.mu.Unlock()
	return gs
}

// setGroups fills in a device's groups.
func (s *Store) setGroups(ctx context.Context, d *api.Device) {
	setGroupsFrom(s.loadGroups(ctx), d)
}

// setGroupsFrom sets d.Groups to those of gs that contain it.
func setGroupsFrom(gs []*api.DeviceGroup, d *api.Device) {
	d.Groups = nil
	for _, g := range gs {
		if g.Contains(d) {
			d.Groups = append(d.Groups, g.ID)
		}
	}
}

// groupsChanged drops what was worked out from the old definitions.
func (s *Store) groupsChanged() {
	s.groups.mu.Lock()
	s.groups.groups = nil
	s.groups.gen++
	s.groups.mu.Unlock()
	s.devs.invalidate()
}

// PutDeviceGroup creates or replaces a group.
func (s *Store) PutDeviceGroup(ctx context.Context, g *api.DeviceGroup) error {
	g.Devices = 0
	defer s.groupsChanged()
	return s.putDoc(ctx, "device_groups", g.ID, g.CreatedAt, g)
}

// GetDeviceGroup loads a group.
func (s *Store) GetDeviceGroup(ctx context.Context, id string) (*api.DeviceGroup, error) {
	var g api.DeviceGroup
	if err := s.getDoc(ctx, "device_groups", id, &g); err != nil {
		return nil, err
	}
	return &g, nil
}

// ListDeviceGroups returns every group, oldest first.
func (s *Store) ListDeviceGroups(ctx context.Context) ([]*api.DeviceGroup, error) {
	return listDocs[api.DeviceGroup](ctx, s, "device_groups")
}

// DeleteDeviceGroup removes a group.
func (s *Store) DeleteDeviceGroup(ctx context.Context, id string) error {
	defer s.groupsChanged()
	return s.deleteDoc(ctx, "device_groups", id)
}
