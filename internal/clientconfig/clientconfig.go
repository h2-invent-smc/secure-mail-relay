// Package clientconfig prüft die Client-Konfigurationen, die der Relay über
// GET /v1/config ausliefert (Schema smc-config.v1, siehe PROTOCOL.md).
//
// Die Dateien stammen vom Betreiber. Sie enthalten Zugangsdaten und werden
// deshalb nie protokolliert; Fehlermeldungen nennen nur Feld und Position.
package clientconfig

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unicode"
)

// Version ist die Schema-Version im Feld "version".
const Version = 1

// WipeVersion ist die Schema-Version der Wipe-Anweisung (smc-config.v2).
const WipeVersion = 2

// AliasVersion ist die Schema-Version einer Config mit Aliasen je Account
// (smc-config.v3, Issue #22): wie Version 1 plus optionales Feld
// "aliases". Version 1 bleibt gültig, darf aber keine Aliase enthalten,
// damit ältere Clients nie ein Feld erhalten, das sie ablehnen.
const AliasVersion = 3

// MeetlingVersion ist die Schema-Version mit vorgegebener Meetling-Adresse
// (smc-config.v5): wie Version 3 plus optionales Feld "meetling". Ältere
// Versionen dürfen es nicht enthalten, damit ältere Clients nie ein Feld
// erhalten, das sie ablehnen.
const MeetlingVersion = 5

// SIPVersion ist die Schema-Version mit SIP-Zugang für das Telefon
// (smc-config.v6): wie Version 5 plus optionales Feld "sip". Ältere
// Versionen dürfen es nicht enthalten.
const SIPVersion = 6

// SIPTransportVersion ist die Schema-Version mit Verbindungsart und
// Verschlüsselung des Telefons (smc-config.v7): wie Version 6 plus optionale
// Felder "transport" und "srtp" in "sip". Version 6 darf sie nicht enthalten.
const SIPTransportVersion = 7

// SwitchVersion ist die Schema-Version mit Schaltern für Telefon und Chat
// (smc-config.v8): wie Version 7 plus optionale Felder "phone" und "chat".
// Ältere Versionen dürfen sie nicht enthalten.
const SwitchVersion = 8

// maxURL ist die Höchstlänge der Homeserver-Adresse.
const maxURL = 500

// maxAliases ist die Höchstzahl der Aliase je Account.
const maxAliases = 20

// Umfänge des Remote-Wipe (PROTOCOL.md, „Remote-Wipe“).
const (
	WipeManaged = "managed"
	WipeAll     = "all"
)

// ValidWipeScope meldet, ob s ein bekannter Umfang ist.
func ValidWipeScope(s string) bool {
	return s == WipeManaged || s == WipeAll
}

// Wipe ist die Antwort von GET /v1/config für einen Token mit
// Wipe-Eintrag (smc-config.v2): Der Client löscht im angegebenen Umfang.
type Wipe struct {
	Version int        `json:"version"`
	Wipe    WipeDetail `json:"wipe"`
}

// WipeDetail nennt den Umfang.
type WipeDetail struct {
	Scope string `json:"scope"`
}

// NewWipe erzeugt die Anweisung; unbekannter Umfang ist ein Fehler.
func NewWipe(scope string) (*Wipe, error) {
	if !ValidWipeScope(scope) {
		return nil, errors.New(`wipe muss "managed" oder "all" sein`)
	}
	return &Wipe{Version: WipeVersion, Wipe: WipeDetail{Scope: scope}}, nil
}

// MaxBytes begrenzt eine Config-Datei.
const MaxBytes = 256 * 1024

const (
	maxEntries = 20
	maxField   = 254
	maxSecret  = 1024
)

// Server ist ein IMAP- oder SMTP-Server.
type Server struct {
	Host     string `json:"host"`
	Port     int    `json:"port"`
	Security string `json:"security"`
}

// Account ist ein Mailkonto.
type Account struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Email    string `json:"email"`
	Username string `json:"username"`
	Password string `json:"password"`
	IMAP     Server `json:"imap"`
	SMTP     Server `json:"smtp"`
	// Aliases: weitere Absenderadressen dieses Kontos (ab Version 3).
	Aliases []Alias `json:"aliases,omitempty"`
}

// Alias ist eine weitere Absenderadresse eines Kontos.
type Alias struct {
	Email string `json:"email"`
	Name  string `json:"name,omitempty"`
}

// Dav ist ein CalDAV-/CardDAV-Konto.
type Dav struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	URL      string `json:"url"`
	Username string `json:"username"`
	Password string `json:"password"`
}

// Config ist eine Client-Konfiguration.
type Config struct {
	Version  int       `json:"version"`
	Accounts []Account `json:"accounts"`
	Dav      []Dav     `json:"dav"`
	// Meetling: vorgegebene Installation (ab Version 5).
	Meetling *Meetling `json:"meetling,omitempty"`
	// SIP: Zugang für das Telefon (ab Version 6).
	SIP *SIP `json:"sip,omitempty"`
	// Phone: Telefon ein- oder ausblenden (ab Version 8).
	Phone *Phone `json:"phone,omitempty"`
	// Chat: Matrix-Chat vorgeben (ab Version 8).
	Chat *Chat `json:"chat,omitempty"`
}

// Phone gibt vor, ob der Client das Telefon anzeigt.
type Phone struct {
	// Enabled ist Pflicht; nil heißt: nicht angegeben.
	Enabled *bool `json:"enabled"`
}

// Chat gibt vor, ob der Client den Matrix-Chat anzeigt, und wahlweise den
// Homeserver. Anmelden muss sich der Nutzer selbst.
type Chat struct {
	// Enabled ist Pflicht; nil heißt: nicht angegeben.
	Enabled    *bool   `json:"enabled"`
	Homeserver *string `json:"homeserver,omitempty"`
}

// SIP ist der Zugang beim SIP-Anbieter. Der Client telefoniert direkt mit
// ihm, nicht durch den Relay.
type SIP struct {
	Server string `json:"server"`
	// Port: nil bedeutet 5061, ohne TLS 5060.
	Port *int `json:"port,omitempty"`
	// Transport: "udp", "tcp" oder "tls" (ab Version 7); nil bedeutet
	// TLS, vor Version 7 UDP.
	Transport *string `json:"transport,omitempty"`
	// SRTP: nur verschlüsselte Gespräche (ab Version 7, nur mit TLS).
	SRTP *bool `json:"srtp,omitempty"`
	// Domain: nur, wenn sie vom Server abweicht.
	Domain   string `json:"domain,omitempty"`
	Username string `json:"username"`
	// AuthUsername: nur, wenn er vom Benutzernamen abweicht.
	AuthUsername string `json:"auth_username,omitempty"`
	Password     string `json:"password"`
	DisplayName  string `json:"display_name,omitempty"`
}

// Meetling gibt die Installation für Konferenzen vor. Der Client lässt dann
// keine andere Adresse zu; anmelden muss sich der Nutzer selbst.
type Meetling struct {
	URL string `json:"url"`
}

// Parse liest und prüft eine Config. Unbekannte Felder sind ein Fehler.
func Parse(data []byte) (*Config, error) {
	if len(data) > MaxBytes {
		return nil, errors.New("config zu groß")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var c Config
	if err := dec.Decode(&c); err != nil {
		return nil, errors.New("config ist kein gültiges JSON nach smc-config.v1")
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("config enthält Daten nach dem JSON-Objekt")
	}
	// Nicht angegebene Listen als leere Listen ausliefern, nie als null
	// (json.Marshal eines nil-Slices); ältere Clients lehnen null ab.
	if c.Accounts == nil {
		c.Accounts = []Account{}
	}
	if c.Dav == nil {
		c.Dav = []Dav{}
	}
	return &c, c.Validate()
}

// readFile liest eine Datei des Betreibers bis max Bytes (+1, damit
// Parse „zu groß“ erkennt). Der Pfad kommt aus der Relay-Konfiguration,
// nie aus dem Netz.
func readFile(path string, max int) ([]byte, error) {
	f, err := os.Open(filepath.Clean(path))
	if err != nil {
		return nil, errors.New("config-datei nicht lesbar")
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, int64(max)+1))
	if err != nil {
		return nil, errors.New("config-datei nicht lesbar")
	}
	return data, nil
}

// Load liest eine Klartext-Datei des Betreibers und prüft sie.
func Load(path string) (*Config, []byte, error) {
	data, err := readFile(path, MaxBytes)
	if err != nil {
		return nil, nil, err
	}
	c, err := Parse(data)
	if err != nil {
		return nil, nil, err
	}
	return c, data, nil
}

// Validate prüft alle Felder.
func (c *Config) Validate() error {
	switch c.Version {
	case Version, AliasVersion, MeetlingVersion, SIPVersion, SIPTransportVersion, SwitchVersion:
	default:
		return fmt.Errorf("version muss %d, %d, %d, %d, %d oder %d sein", Version, AliasVersion, MeetlingVersion, SIPVersion, SIPTransportVersion, SwitchVersion)
	}
	if c.Meetling != nil {
		if c.Version < MeetlingVersion {
			return fmt.Errorf("meetling: nur ab version %d", MeetlingVersion)
		}
		if err := meetlingURL(c.Meetling.URL); err != nil {
			return fmt.Errorf("meetling.url: %w", err)
		}
	}
	if c.SIP != nil {
		if c.Version < SIPVersion {
			return fmt.Errorf("sip: nur ab version %d", SIPVersion)
		}
		if c.Version < SIPTransportVersion && (c.SIP.Transport != nil || c.SIP.SRTP != nil) {
			return fmt.Errorf("sip.transport und sip.srtp: nur ab version %d", SIPTransportVersion)
		}
		if err := sip(c.SIP, c.Version); err != nil {
			return fmt.Errorf("sip.%w", err)
		}
	}
	if err := switches(c); err != nil {
		return err
	}
	if len(c.Accounts) == 0 && len(c.Dav) == 0 && c.Meetling == nil && c.SIP == nil && c.Phone == nil && c.Chat == nil {
		return errors.New("weder accounts noch dav noch meetling, sip, phone oder chat angegeben")
	}
	if len(c.Accounts) > maxEntries || len(c.Dav) > maxEntries {
		return fmt.Errorf("höchstens %d accounts und %d dav", maxEntries, maxEntries)
	}
	ids := map[string]bool{}
	for i, a := range c.Accounts {
		at := fmt.Sprintf("accounts[%d]", i)
		if err := checkID(a.ID, ids); err != nil {
			return fmt.Errorf("%s.id: %w", at, err)
		}
		if err := text(a.Name, 100); err != nil {
			return fmt.Errorf("%s.name: %w", at, err)
		}
		if err := email(a.Email); err != nil {
			return fmt.Errorf("%s.email: %w", at, err)
		}
		if err := text(a.Username, maxField); err != nil {
			return fmt.Errorf("%s.username: %w", at, err)
		}
		if err := secret(a.Password); err != nil {
			return fmt.Errorf("%s.password: %w", at, err)
		}
		if err := server(a.IMAP); err != nil {
			return fmt.Errorf("%s.imap: %w", at, err)
		}
		if err := server(a.SMTP); err != nil {
			return fmt.Errorf("%s.smtp: %w", at, err)
		}
		if err := aliases(c.Version, a); err != nil {
			return fmt.Errorf("%s.aliases: %w", at, err)
		}
	}
	for i, d := range c.Dav {
		at := fmt.Sprintf("dav[%d]", i)
		if err := checkID(d.ID, ids); err != nil {
			return fmt.Errorf("%s.id: %w", at, err)
		}
		if err := text(d.Name, 100); err != nil {
			return fmt.Errorf("%s.name: %w", at, err)
		}
		if err := httpsURL(d.URL); err != nil {
			return fmt.Errorf("%s.url: %w", at, err)
		}
		if err := text(d.Username, maxField); err != nil {
			return fmt.Errorf("%s.username: %w", at, err)
		}
		if err := secret(d.Password); err != nil {
			return fmt.Errorf("%s.password: %w", at, err)
		}
	}
	return nil
}

// aliases prüft die Aliase eines Accounts (ab Version 3).
func aliases(version int, a Account) error {
	if a.Aliases == nil {
		return nil
	}
	if version < AliasVersion {
		return fmt.Errorf("nur ab version %d", AliasVersion)
	}
	if len(a.Aliases) > maxAliases {
		return fmt.Errorf("höchstens %d", maxAliases)
	}
	seen := map[string]bool{strings.ToLower(a.Email): true}
	for i, al := range a.Aliases {
		if err := email(al.Email); err != nil {
			return fmt.Errorf("[%d].email: %w", i, err)
		}
		if al.Name != "" {
			if err := text(al.Name, 100); err != nil {
				return fmt.Errorf("[%d].name: %w", i, err)
			}
		}
		k := strings.ToLower(al.Email)
		if seen[k] {
			return fmt.Errorf("[%d].email: doppelt oder gleich der Kontoadresse", i)
		}
		seen[k] = true
	}
	return nil
}

// checkID: 1–64 Zeichen a–z, 0–9, „-“; eindeutig über accounts und dav.
func checkID(id string, seen map[string]bool) error {
	if id == "" || len(id) > 64 {
		return errors.New("fehlt oder ist zu lang")
	}
	for _, r := range id {
		if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' {
			return errors.New("nur a-z, 0-9 und -")
		}
	}
	if seen[id] {
		return errors.New("doppelt")
	}
	seen[id] = true
	return nil
}

func text(s string, max int) error {
	if strings.TrimSpace(s) == "" {
		return errors.New("fehlt")
	}
	if len(s) > max {
		return errors.New("zu lang")
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return errors.New("enthält Steuerzeichen")
		}
	}
	return nil
}

func secret(s string) error {
	if s == "" {
		return errors.New("fehlt")
	}
	if len(s) > maxSecret {
		return errors.New("zu lang")
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return errors.New("enthält Steuerzeichen")
		}
	}
	return nil
}

func email(s string) error {
	if err := text(s, maxField); err != nil {
		return err
	}
	local, domain, ok := strings.Cut(s, "@")
	if !ok || local == "" || domain == "" || strings.ContainsAny(s, " <>\"") || strings.Contains(domain, "@") {
		return errors.New("ungültige Adresse")
	}
	return nil
}

func hostname(h string) error {
	if h == "" || len(h) > 253 {
		return errors.New("host fehlt oder ist zu lang")
	}
	if net.ParseIP(h) != nil {
		return nil
	}
	for _, label := range strings.Split(h, ".") {
		if label == "" || len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return errors.New("ungültiger host")
		}
		for _, r := range label {
			if (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '-' {
				return errors.New("ungültiger host")
			}
		}
	}
	return nil
}

func server(s Server) error {
	if err := hostname(s.Host); err != nil {
		return err
	}
	if s.Port < 1 || s.Port > 65535 {
		return errors.New("ungültiger port")
	}
	if s.Security != "tls" && s.Security != "starttls" {
		return errors.New(`security muss "tls" oder "starttls" sein`)
	}
	return nil
}

func httpsURL(s string) error {
	if len(s) > 2000 {
		return errors.New("zu lang")
	}
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Fragment != "" {
		return errors.New("nur https:// ohne Zugangsdaten in der Adresse")
	}
	return hostname(u.Hostname())
}

// meetlingURL: wie httpsURL, zusätzlich ohne Abfrage; ein Unterpfad ist
// erlaubt.
func meetlingURL(s string) error {
	if err := httpsURL(s); err != nil {
		return err
	}
	if strings.ContainsAny(s, "?#\\ ") {
		return errors.New("ohne Abfrage, Fragment und Leerzeichen")
	}
	return nil
}

// switches prüft die Vorgaben für Telefon und Chat.
func switches(c *Config) error {
	if (c.Phone != nil || c.Chat != nil) && c.Version < SwitchVersion {
		return fmt.Errorf("phone und chat: nur ab version %d", SwitchVersion)
	}
	if c.Phone != nil && c.Phone.Enabled == nil {
		return errors.New("phone.enabled: fehlt")
	}
	if c.Chat == nil {
		return nil
	}
	if c.Chat.Enabled == nil {
		return errors.New("chat.enabled: fehlt")
	}
	if c.Chat.Homeserver != nil {
		if err := homeserverURL(*c.Chat.Homeserver); err != nil {
			return fmt.Errorf("chat.homeserver: %w", err)
		}
	}
	return nil
}

// homeserverURL: https mit Host und wahlweise Port, ohne Pfad und Abfrage.
func homeserverURL(s string) error {
	if len(s) > maxURL || !strings.HasPrefix(s, "https://") {
		return errors.New("nur eine https://-Adresse")
	}
	if err := meetlingURL(s); err != nil {
		return err
	}
	u, err := url.Parse(s)
	if err != nil || (u.Path != "" && u.Path != "/") {
		return errors.New("ohne Pfad")
	}
	if p := u.Port(); p != "" {
		if n, err := strconv.Atoi(p); err != nil || n < 1 || n > 65535 {
			return errors.New("ungültiger port")
		}
	}
	return nil
}

// sip prüft den Zugang nach denselben Regeln wie der Client.
func sip(s *SIP, version int) error {
	if err := hostname(s.Server); err != nil {
		return fmt.Errorf("server: %w", err)
	}
	if strings.Contains(s.Server+s.Domain, ":") {
		return errors.New("server: IPv6-Adressen kennt der Client nicht")
	}
	if s.Port != nil && (*s.Port < 1 || *s.Port > 65535) {
		return errors.New("port: ungültiger port")
	}
	tls := version >= SIPTransportVersion
	if s.Transport != nil {
		switch *s.Transport {
		case "udp", "tcp":
			tls = false
		case "tls":
		default:
			return errors.New(`transport: nur "udp", "tcp" oder "tls"`)
		}
	}
	// Der Schlüssel für SRTP geht über die SIP-Verbindung: ohne TLS wäre er
	// mitlesbar.
	if s.SRTP != nil && *s.SRTP && !tls {
		return errors.New(`srtp: nur mit transport "tls"`)
	}
	if s.Domain != "" {
		if err := hostname(s.Domain); err != nil {
			return fmt.Errorf("domain: %w", err)
		}
	}
	if err := sipUser(s.Username); err != nil {
		return fmt.Errorf("username: %w", err)
	}
	if err := sipText(s.AuthUsername); err != nil {
		return fmt.Errorf("auth_username: %w", err)
	}
	if err := secret(s.Password); err != nil {
		return fmt.Errorf("password: %w", err)
	}
	if err := sipText(s.DisplayName); err != nil {
		return fmt.Errorf("display_name: %w", err)
	}
	return nil
}

// sipUser: Benutzerteil einer SIP-Adresse, nur Zeichen ohne Sonderbedeutung.
func sipUser(s string) error {
	if s == "" || len(s) > 100 {
		return errors.New("fehlt oder ist zu lang")
	}
	for _, r := range s {
		if (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && !strings.ContainsRune("-_.+~*#", r) {
			return errors.New("nur Buchstaben, Ziffern und -_.+~*#")
		}
	}
	return nil
}

// sipText: optionale Angabe, die in Anführungszeichen in SIP-Kopfzeilen
// steht.
func sipText(s string) error {
	if s == "" {
		return nil
	}
	if strings.ContainsAny(s, "\"\\<>") {
		return errors.New(`ohne ", \, < und >`)
	}
	return text(s, 100)
}
