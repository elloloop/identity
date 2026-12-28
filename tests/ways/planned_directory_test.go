//go:build e2e

package ways

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
)

// TestADirectoryLeavesNoWorkAddress has a directory add somebody, move them to another address and switch them off, in
// a product that keeps of a work address only its domain and a digest. No address is in the database or in the log.
func TestADirectoryLeavesNoWorkAddress(t *testing.T) {
	t.Parallel()
	r := newProductsRoom(t)
	w := r.w
	const first, second = "tessa.lindqvist@" + productsWork, "tessa.moreau@" + productsWork
	directory := r.acme.Admin().ConnectDirectory(Entra)
	for _, sent := range []Listed{
		{ExternalID: "e-1", Address: first, Name: "Quiet Heron", Active: true},
		{ExternalID: "e-1", Address: second, Name: "Quiet Heron", Active: true},
		{ExternalID: "e-1", Address: second, Name: "Quiet Heron", Active: false},
	} {
		directory.Sends(sent)
		for _, address := range []string{first, second} {
			if in := w.Database.Holds(address); len(in) > 0 {
				t.Errorf("the database has %s in %v", address, in)
			}
			if line := w.Log.Holds(address); line != "" {
				t.Errorf("the log has %s: %s", address, line)
			}
		}
	}
}

// TestADirectoryTakesThirtyOutAtOnce has a directory delete thirty people at one moment. Each call is answered that it
// is done, and the directory finds none of them afterwards.
func TestADirectoryTakesThirtyOutAtOnce(t *testing.T) {
	t.Parallel()
	w := New(t, raceRoom())
	directory := raceAcme(w).Admin().ConnectDirectory(Entra)
	people := make([]Listed, 30)
	for i := range people {
		people[i] = Listed{
			ExternalID: fmt.Sprintf("e-%d", i), Address: fmt.Sprintf("leaver%d@acme.example", i),
			Name: "Quiet Heron", Active: true,
		}
	}
	directory.Sends(people...)

	answered := AtOnce(w, len(people), func(i int) int {
		id := directory.ids[strings.ToLower(people[i].Address)]
		return directory.Calls(http.MethodDelete, scimUsers+"/"+id, "").Status
	})

	for i, who := range people {
		Equal(t, "how the removal of "+who.Address+" was answered", answered[i], http.StatusNoContent)
		if directory.looksUp("externalId", who.ExternalID) != nil {
			t.Errorf("the directory still finds %s, whom it removed", who.Address)
		}
	}
}
