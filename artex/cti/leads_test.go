package cti

import (
	"fmt"
	"testing"
)

func TestLeadsOfANewRound(t *testing.T) {
	c := Case{Round: 1, Leads: []Lead{{ID: "p", Author: LeadPerson, Status: LeadOpen, Round: 1, Loop: 2}, {ID: "a", Status: LeadOpen, Round: 1, Loop: 2}}}
	c.ReturnLeads()
	c.Round = 2
	if !c.Waiting() || c.Leads[1].Status != LeadUnanswered {
		t.Fatalf("%+v", c.Leads)
	}
	c.AdoptLeads(1)
	if l := c.LeadsOf(1); c.Waiting() || len(l) != 1 || l[0].ID != "p" || l[0].Status != LeadOpen || c.Leads[0].ID != "a" {
		t.Fatalf("%+v", c.Leads)
	}

	c = Case{Leads: []Lead{{ID: "w", Status: LeadWaiting}}}
	for i := range keepLeads + 5 {
		c.Leads = append(c.Leads, Lead{ID: fmt.Sprint(i), Status: LeadAnswered})
	}
	c.trimLeads()
	if len(c.Leads) != keepLeads || c.Leads[0].ID != "w" || c.Leads[1].ID != "6" {
		t.Fatalf("%d %s %s", len(c.Leads), c.Leads[0].ID, c.Leads[1].ID)
	}
}
