package connector

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestCloudflaredImportRetainsOnlyDeclaredFields(t *testing.T) {
	var events []Event
	emit := func(event Event) error {
		events = append(events, event)
		return nil
	}
	prechecks := `{"RunID":"private-run","Results":[{"Type":0,"ProbeStatus":0},{"Type":1,"ProbeStatus":1,"Target":"private-host"},{"Type":2,"ProbeStatus":0}]}`
	logs := `{"time":"2026-01-01T00:00:00Z","protocol":"http2","location":"ABC","connection":"private-id","ip":"192.0.2.10","message":"Registered tunnel connection"}`
	if err := ReadPrechecks(strings.NewReader(prechecks), emit); err != nil {
		t.Fatal(err)
	}
	if err := ReadRegistrations(strings.NewReader(logs), emit); err != nil {
		t.Fatal(err)
	}
	if len(events) != 3 || events[0].Protocol != "quic" || events[0].Outcome != "fail" ||
		events[1].Protocol != "http2" || events[1].Outcome != "pass" || events[2].Colo != "ABC" ||
		events[2].Outcome != "registered" || events[2].At == nil {
		t.Fatalf("unexpected events: %+v", events)
	}
	output, err := json.Marshal(events)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(output), "private-") || strings.Contains(string(output), "192.0.2.10") {
		t.Fatalf("unexpected fields in output: %s", output)
	}
}
