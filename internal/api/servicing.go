package api

import "time"

// Planned servicing: the physical work people do on devices (cleaning fans,
// replacing filters or batteries, inspections). A plan says which devices
// need what and how often; records say what was done, when and by whom. When
// a device is next due is worked out from its records, never stored.
//
// Dates here are calendar dates ("2027-01-31"), not moments: a service is
// due on a day.

// ServicePlan is recurring servicing for a set of devices.
type ServicePlan struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	// Instructions tell whoever does the work what it involves.
	Instructions string `json:"instructions,omitempty"`
	Enabled      bool   `json:"enabled"`
	// Selector picks the devices; empty means every device (of the client).
	Selector Selector `json:"selector"`
	// Every and Unit are the interval, e.g. 6 months.
	Every int    `json:"every"`
	Unit  string `json:"unit"` // days | weeks | months | years
	// FirstDue is when devices already enrolled by then are first due.
	// Without it, a device is first due one interval after it was enrolled
	// or the plan was made, whichever is later.
	FirstDue string `json:"first_due,omitempty"`
	// RemindDays is how long before the date a device counts as due soon (default 14).
	RemindDays *int `json:"remind_days,omitempty"`
	// Checklist is what to check or do; each service records a result for every item.
	Checklist []string `json:"checklist,omitempty"`
	// TimeZone decides when a day starts (default UTC).
	TimeZone string `json:"time_zone,omitempty"`
	// ClientScope is set when the plan belongs to a client: it only ever
	// covers that client's devices.
	ClientScope Selector  `json:"client_scope"`
	CreatedBy   string    `json:"created_by,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
	// Counts are computed on read, over the devices the caller sees.
	Counts *ServiceCounts `json:"counts,omitempty"`
}

// Remind is RemindDays or its default.
func (p *ServicePlan) Remind() int {
	if p.RemindDays == nil {
		return 14
	}
	return *p.RemindDays
}

// ServiceCounts counts devices by how soon servicing is due.
type ServiceCounts struct {
	Devices int `json:"devices"`
	Overdue int `json:"overdue"`
	Soon    int `json:"soon"`
}

// When a device is due for servicing.
const (
	ServiceOverdue = "overdue" // the date has passed
	ServiceSoon    = "soon"    // within the plan's remind_days (or today)
	ServiceOK      = "ok"
)

// ServiceItem is one device's servicing under one plan.
type ServiceItem struct {
	DeviceID   string `json:"device_id"`
	DeviceName string `json:"device_name"`
	Customer   string `json:"customer,omitempty"`
	Location   string `json:"location,omitempty"`
	PlanID     string `json:"plan_id"`
	PlanName   string `json:"plan_name"`
	Due        string `json:"due"`
	DaysLeft   int    `json:"days_left"` // negative: overdue by that many days
	State      string `json:"state"`     // overdue | soon | ok
	// LastDone is when it was last serviced; empty if never.
	LastDone string `json:"last_done,omitempty"`
	// Postponed: the date was moved to Due by a postponement.
	Postponed bool `json:"postponed,omitempty"`
}

// ServicePlanInfo is what someone doing the work needs to know of a plan.
type ServicePlanInfo struct {
	ID           string   `json:"id"`
	Name         string   `json:"name"`
	Instructions string   `json:"instructions,omitempty"`
	Checklist    []string `json:"checklist,omitempty"`
	// CanPostpone: the caller may move a due date under this plan.
	CanPostpone bool `json:"can_postpone"`
}

// Servicing is what is due across the devices the caller sees.
type Servicing struct {
	Counts ServiceCounts `json:"counts"` // Devices counts devices under any plan; the others count services
	// Items, soonest due first. Truncated when there were more than the limit.
	Items     []ServiceItem     `json:"items"`
	Truncated bool              `json:"truncated,omitempty"`
	Plans     []ServicePlanInfo `json:"plans"` // the plans of the items
	// Warranties are devices whose warranty ended recently or ends soon, soonest first.
	Warranties []WarrantyItem `json:"warranties"`
}

// WarrantyItem is a device whose warranty ended recently or ends soon.
type WarrantyItem struct {
	DeviceID   string `json:"device_id"`
	DeviceName string `json:"device_name"`
	Customer   string `json:"customer,omitempty"`
	Until      string `json:"until"`
	DaysLeft   int    `json:"days_left"`
}

// DeviceServicing is one device's servicing: what is due and what was done.
type DeviceServicing struct {
	Items   []ServiceItem     `json:"items"`
	Plans   []ServicePlanInfo `json:"plans"`
	Records []*ServiceRecord  `json:"records"` // newest first
	// Truncated: there are older records.
	Truncated bool `json:"truncated,omitempty"`
}

// Kinds of service record.
const (
	ServiceDone      = "done"      // the work of a plan, or one-off work such as a repair
	ServicePostponed = "postponed" // a due date was moved
)

// Checklist results.
const (
	CheckItemOK      = "ok"
	CheckItemProblem = "problem"
	CheckItemSkipped = "skipped"
)

// ServiceResult is what was found for one checklist item.
type ServiceResult struct {
	Item   string `json:"item"`
	Result string `json:"result"` // ok | problem | skipped
	Note   string `json:"note,omitempty"`
}

// ServiceRecord is something that happened in a device's servicing.
// Records aren't edited; a wrong one is deleted and entered again.
type ServiceRecord struct {
	ID         string `json:"id"`
	DeviceID   string `json:"device_id"`
	DeviceName string `json:"device_name,omitempty"` // set on read
	// PlanID is the plan it was done for; empty for one-off work. Title is
	// the plan's name at the time, or what the one-off work was.
	PlanID string `json:"plan_id,omitempty"`
	Title  string `json:"title"`
	Kind   string `json:"kind"`
	// Date is the day the work was done (or the postponement decided).
	Date string `json:"date"`
	// Until is the new due date of a postponement.
	Until string `json:"until,omitempty"`
	// DoneBy is who did the work, which may not be who recorded it.
	DoneBy  string          `json:"done_by,omitempty"`
	Note    string          `json:"note,omitempty"`
	Results []ServiceResult `json:"results,omitempty"`
	// Problems counts the results that found a problem.
	Problems  int       `json:"problems,omitempty"`
	CreatedBy string    `json:"created_by,omitempty"` // who recorded it
	CreatedAt time.Time `json:"created_at"`
	// Vendor: recorded by a fleet-wide account, so a client can't delete it.
	Vendor bool `json:"vendor,omitempty"`
}

// CreateServiceRecordRequest records the same work, or the same
// postponement, on one or more devices: all of them or none.
type CreateServiceRecordRequest struct {
	DeviceIDs []string        `json:"device_ids"`
	PlanID    string          `json:"plan_id"`
	Title     string          `json:"title"` // one-off work only
	Kind      string          `json:"kind"`  // done (default) | postponed
	Date      string          `json:"date"`  // done: default today
	Until     string          `json:"until"` // postponed: the new date
	DoneBy    string          `json:"done_by"`
	Note      string          `json:"note"`
	Results   []ServiceResult `json:"results"`
}
