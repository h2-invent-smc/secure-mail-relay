package clientconfig

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

const sipGut = `{"server":"sip.example.org","username":"200","password":"p"}`

// mitSIP hängt das Feld "sip" an eine gültige Config an.
func mitSIP(version int, sip string) string {
	return strings.TrimSuffix(cfg(version, ""), "}") + `,"sip":` + sip + `}`
}

func TestSIPGueltig(t *testing.T) {
	for name, doc := range map[string]string{
		"mit Konto": mitSIP(6, sipGut),
		"alle Felder": mitSIP(6, `{"server":"192.0.2.10","port":5070,"domain":"example.org","username":"+4930123456",`+
			`"auth_username":"erika@example.org","password":"p","display_name":"Erika Beispiel"}`),
		"nur SIP":      `{"version":6,"sip":` + sipGut + `}`,
		"mit Meetling": `{"version":6,"meetling":{"url":"https://meet.example.org/"},"sip":` + sipGut + `}`,
		"mit Aliasen":  cfg(6, `[{"email":"info@example.org"}]`),
		"ohne SIP":     cfg(6, ""),
	} {
		if _, err := Parse([]byte(doc)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	// Ohne Zugang fehlt das Feld in der Ausgabe (ältere Clients).
	c, _ := Parse([]byte(cfg(5, "")))
	if out, _ := json.Marshal(c); strings.Contains(string(out), "sip") {
		t.Fatalf("v5 enthält sip: %s", out)
	}
	// Ohne Port bleibt er weg; der Client nimmt den Standard.
	c, _ = Parse([]byte(mitSIP(6, sipGut)))
	if out, _ := json.Marshal(c.SIP); string(out) != sipGut {
		t.Fatalf("Ausgabe: %s", out)
	}
}

func TestSIPUngueltig(t *testing.T) {
	ersetzt := func(alt, neu string) string { return mitSIP(6, strings.Replace(sipGut, alt, neu, 1)) }
	for name, doc := range map[string]string{
		"in Version 1":         mitSIP(1, sipGut),
		"in Version 3":         mitSIP(3, sipGut),
		"in Version 5":         mitSIP(5, sipGut),
		"in Version 8":         mitSIP(8, sipGut),
		"nichts angegeben":     `{"version":6}`,
		"leer":                 mitSIP(6, `{}`),
		"ohne Passwort":        ersetzt(`"p"`, `""`),
		"ohne Benutzer":        ersetzt(`"200"`, `""`),
		"Benutzer mit Host":    ersetzt(`"200"`, `"200@evil.test"`),
		"Benutzer mit Umbruch": ersetzt(`"200"`, `"200\r\nVia: x"`),
		"Server mit Schema":    ersetzt("sip.example.org", "sip:sip.example.org"),
		"Server mit Port":      ersetzt("sip.example.org", "sip.example.org:5060"),
		"IPv6":                 ersetzt("sip.example.org", "2001:db8::1"),
		"Port 0":               ersetzt(`"username"`, `"port":0,"username"`),
		"Port zu groß":         ersetzt(`"username"`, `"port":65536,"username"`),
		"Domain ungültig":      ersetzt(`"username"`, `"domain":"a b","username"`),
		"Name mit Zeichen":     ersetzt(`"username"`, `"display_name":"a\"b","username"`),
		"Anmeldename":          ersetzt(`"username"`, `"auth_username":"a\nb","username"`),
		"transport in v6":      ersetzt(`"username"`, `"transport":"tls","username"`),
		"srtp in v6":           ersetzt(`"username"`, `"srtp":false,"username"`),
		"unbekanntes Feld":     ersetzt(`"username"`, `"proxy":"x","username"`),
	} {
		_, err := Parse([]byte(doc))
		if err == nil {
			t.Errorf("%s: angenommen", name)
		}
	}
	// Fehler nennen nur das Feld, nie den Inhalt.
	_, err := Parse([]byte(mitSIP(6, `{"server":"sip.example.org","username":"200","password":"geheim\n"}`)))
	if err == nil || strings.Contains(err.Error(), "geheim") || !strings.Contains(err.Error(), "sip.password") {
		t.Fatalf("Fehlertext: %v", err)
	}
}

func TestSIPVerbindung(t *testing.T) {
	mit := func(felder string) string {
		return mitSIP(7, strings.Replace(sipGut, `"username"`, felder+`"username"`, 1))
	}
	for _, felder := range []string{
		"",
		`"transport":"udp",`,
		`"transport":"tcp","srtp":false,`,
		`"transport":"tls",`,
		`"srtp":true,`,
		`"transport":"tls","srtp":true,"port":5061,`,
	} {
		c, err := Parse([]byte(mit(felder)))
		if err != nil {
			t.Errorf("%s: %v", felder, err)
			continue
		}
		// Die Angaben kommen unverändert beim Client an.
		out, _ := json.Marshal(c.SIP)
		var ist, soll map[string]any
		_ = json.Unmarshal(out, &ist)
		_ = json.Unmarshal([]byte(strings.Replace(sipGut, `"username"`, felder+`"username"`, 1)), &soll)
		if !reflect.DeepEqual(ist, soll) {
			t.Errorf("%s: Ausgabe %s", felder, out)
		}
	}
	for _, felder := range []string{
		`"transport":"udp","srtp":true,`,
		`"transport":"tcp","srtp":true,`,
		`"transport":"TLS",`,
		`"transport":"",`,
		`"transport":"ws",`,
		`"transport":"tls","srtp":"ja",`,
		`"transport":"tls","verify":false,`,
	} {
		if _, err := Parse([]byte(mit(felder))); err == nil {
			t.Errorf("%s: angenommen", felder)
		}
	}
}
