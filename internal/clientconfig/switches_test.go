package clientconfig

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestSchalterAbVersion8(t *testing.T) {
	mit := func(version int, felder string) []byte {
		return []byte(fmt.Sprintf(`{"version":%d,%s}`, version, felder))
	}
	for _, felder := range []string{
		`"phone":{"enabled":false}`,
		`"phone":{"enabled":true},"chat":{"enabled":false}`,
		`"chat":{"enabled":true,"homeserver":"https://matrix.example.org"}`,
		`"chat":{"enabled":true,"homeserver":"https://matrix.example.org:8448/"}`,
		`"sip":` + sipGut + `,"phone":{"enabled":true}`,
	} {
		c, err := Parse(mit(8, felder))
		if err != nil {
			t.Errorf("%s: %v", felder, err)
			continue
		}
		// Die Angaben kommen unverändert beim Client an, auch "false".
		out, _ := json.Marshal(c)
		if !strings.Contains(string(out), felder) {
			t.Errorf("%s: Ausgabe %s", felder, out)
		}
	}
	for _, v := range []int{1, 3, 5, 6, 7, 9} {
		for _, felder := range []string{`"phone":{"enabled":true}`, `"chat":{"enabled":true}`} {
			if _, err := Parse(mit(v, felder)); err == nil {
				t.Errorf("version %d: %s angenommen", v, felder)
			}
		}
	}
	for _, felder := range []string{
		`"phone":null,"chat":null`,
		`"phone":{}`,
		`"phone":true`,
		`"phone":{"enabled":null}`,
		`"phone":{"enabled":"ja"}`,
		`"phone":{"enabled":true,"x":1}`,
		`"chat":{"homeserver":"https://matrix.example.org"}`,
		`"chat":{"enabled":true,"token":"x"}`,
		`"chat":{"enabled":true,"homeserver":""}`,
		`"chat":{"enabled":true,"homeserver":"matrix.example.org"}`,
		`"chat":{"enabled":true,"homeserver":"http://matrix.example.org"}`,
		`"chat":{"enabled":true,"homeserver":"https://a:b@matrix.example.org"}`,
		`"chat":{"enabled":true,"homeserver":"https://matrix.example.org/pfad"}`,
		`"chat":{"enabled":true,"homeserver":"https://matrix.example.org/?x=1"}`,
		`"chat":{"enabled":true,"homeserver":"https://matrix.example.org/#x"}`,
		`"chat":{"enabled":true,"homeserver":"https://matrix.example.org:99999"}`,
	} {
		if _, err := Parse(mit(8, felder)); err == nil {
			t.Errorf("%s: angenommen", felder)
		}
	}
}
