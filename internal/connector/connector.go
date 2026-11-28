package connector

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"
)

type Event struct {
	Source   string     `json:"source"`
	At       *time.Time `json:"at,omitempty"`
	Protocol string     `json:"protocol"`
	Outcome  string     `json:"outcome"`
	Colo     string     `json:"colo,omitempty"`
	Port     int        `json:"port"`
}

// ReadPrechecks imports transport results from the prechecks.json collected by cloudflared.
func ReadPrechecks(r io.Reader, emit func(Event) error) error {
	var data struct {
		Results *[]struct {
			Type        *int
			ProbeStatus *int
		}
	}
	decoder := json.NewDecoder(r)
	if err := decoder.Decode(&data); err != nil || data.Results == nil {
		return errors.New("expected a cloudflared prechecks.json report")
	}
	if decoder.Decode(new(any)) != io.EOF {
		return errors.New("unexpected data after the cloudflared prechecks report")
	}
	for _, row := range *data.Results {
		if row.Type == nil || row.ProbeStatus == nil {
			return errors.New("prechecks result is missing Type or ProbeStatus")
		}
		var protocol string
		switch *row.Type {
		case 1:
			protocol = "quic"
		case 2:
			protocol = "http2"
		default:
			continue
		}
		status := *row.ProbeStatus
		outcomes := []string{"pass", "fail", "skip"}
		if status < 0 || status >= len(outcomes) {
			return errors.New("unknown precheck status")
		}
		if err := emit(Event{Source: "precheck", Protocol: protocol, Outcome: outcomes[status], Port: 7844}); err != nil {
			return err
		}
	}
	return nil
}

// ReadRegistrations retains the protocol and location of successful tunnel registrations.
func ReadRegistrations(r io.Reader, emit func(Event) error) error {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 16*1024), 1024*1024)
	for line := 1; scanner.Scan(); line++ {
		if len(scanner.Bytes()) == 0 {
			continue
		}
		var record struct {
			Time     time.Time `json:"time"`
			Message  string    `json:"message"`
			Protocol string    `json:"protocol"`
			Location string    `json:"location"`
		}
		if err := json.Unmarshal(scanner.Bytes(), &record); err != nil {
			return fmt.Errorf("registration log line %d: expected a JSON record with an RFC3339 time", line)
		}
		if record.Message != "Registered tunnel connection" || (record.Protocol != "quic" && record.Protocol != "http2") {
			continue
		}
		var at *time.Time
		if !record.Time.IsZero() {
			timestamp := record.Time.UTC()
			at = &timestamp
		}
		colo := record.Location
		if len(colo) != 3 || colo[0] < 'A' || colo[0] > 'Z' || colo[1] < 'A' || colo[1] > 'Z' || colo[2] < 'A' || colo[2] > 'Z' {
			colo = ""
		}
		if err := emit(Event{Source: "registration", At: at, Protocol: record.Protocol, Outcome: "registered", Colo: colo, Port: 7844}); err != nil {
			return err
		}
	}
	return scanner.Err()
}
