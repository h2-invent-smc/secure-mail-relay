package clientconfig

import (
	"encoding/json"
	"strings"
	"testing"
)

// mitMeetling hängt das Feld "meetling" an eine gültige Config an.
func mitMeetling(version int, meetling string) string {
	return strings.TrimSuffix(cfg(version, ""), "}") + `,"meetling":` + meetling + `}`
}

func TestMeetlingGueltig(t *testing.T) {
	for name, doc := range map[string]string{
		"mit Konto":      mitMeetling(5, `{"url":"https://meet.example.org"}`),
		"mit Unterpfad":  mitMeetling(5, `{"url":"https://meet.example.org:8443/meetling/"}`),
		"nur Meetling":   `{"version":5,"meetling":{"url":"https://meet.example.org/"}}`,
		"ohne Meetling":  cfg(5, ""),
		"mit Aliasen":    cfg(5, `[{"email":"info@example.org"}]`),
		"null wie fehlt": mitMeetling(5, `null`),
	} {
		if _, err := Parse([]byte(doc)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	// Ohne Vorgabe fehlt das Feld in der Ausgabe (ältere Clients).
	c, _ := Parse([]byte(cfg(3, "")))
	if out, _ := json.Marshal(c); strings.Contains(string(out), "meetling") {
		t.Fatalf("v3 enthält meetling: %s", out)
	}
}

func TestMeetlingUngueltig(t *testing.T) {
	gut := `{"url":"https://meet.example.org/"}`
	for name, doc := range map[string]string{
		"in Version 1":     mitMeetling(1, gut),
		"in Version 3":     mitMeetling(3, gut),
		"nichts angegeben": `{"version":5}`,
		"leer":             mitMeetling(5, `{}`),
		"http":             mitMeetling(5, `{"url":"http://meet.example.org/"}`),
		"ohne Schema":      mitMeetling(5, `{"url":"meet.example.org"}`),
		"Zugangsdaten":     mitMeetling(5, `{"url":"https://a:b@meet.example.org/"}`),
		"Abfrage":          mitMeetling(5, `{"url":"https://meet.example.org/?x=1"}`),
		"leere Abfrage":    mitMeetling(5, `{"url":"https://meet.example.org/?"}`),
		"Fragment":         mitMeetling(5, `{"url":"https://meet.example.org/#x"}`),
		"Rückstrich":       mitMeetling(5, `{"url":"https://meet.example.org/\\x"}`),
		"unbekanntes Feld": mitMeetling(5, `{"url":"https://meet.example.org/","token":"x"}`),
	} {
		if _, err := Parse([]byte(doc)); err == nil {
			t.Errorf("%s: angenommen", name)
		}
	}
}
