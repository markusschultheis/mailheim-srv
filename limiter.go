// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package main

import (
	"log"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"
)

// limiter bremst Passwort-Rateversuche – für alle Dienste gemeinsam (IMAP, SMTP,
// Weboberfläche), damit ein Angreifer nicht einfach den Dienst wechselt.
//
// Je Adresse (IPv6 je /64-Netz: ein Anschluss verfügt über das ganze Netz):
//   - Versuche derselben Adresse werden nacheinander geprüft, nie gleichzeitig. Sonst
//     liefen über viele gleichzeitige Verbindungen Dutzende Versuche parallel durch, bevor der erste Fehlschlag gezählt ist.
//   - Nach jedem Fehlversuch 2 Sekunden Pause (die Adresse bleibt so lange belegt).
//   - 10 Fehlversuche in 10 Minuten sperren die Adresse; jede weitere Sperre innerhalb
//     von 24 Stunden dauert länger: 10 Minuten, 1 Stunde, 6 Stunden, 24 Stunden.
//
// Je Konto (gegen verteilte Angriffe aus vielen Adressen):
//   - 20 Fehlversuche in einer Stunde, gleich von wo, sperren das Konto für Adressen,
//     von denen es sich in den letzten 30 Tagen nicht erfolgreich angemeldet hat, und
//     für Adressen außerhalb des eigenen Netzes. Die eigenen Geräte arbeiten weiter;
//     ein Angreifer kann die Familie so nicht aussperren.
//   - Gesperrte Versuche prüfen das Passwort gar nicht erst.
type limiter struct {
	mu    sync.Mutex
	fails map[string][]time.Time // Adresse -> Fehlversuche
	who   map[string]string      // Adresse -> zuletzt versuchter Nutzer (Anzeige)
	until map[string]time.Time   // Adresse -> gesperrt bis
	stks  map[string][]time.Time // Adresse -> Sperren der letzten 24 Stunden (Stufe)
	swept time.Time

	accFails map[string][]time.Time          // Konto -> Fehlversuche
	accUntil map[string]time.Time            // Konto -> gesperrt bis
	accStks  map[string][]time.Time          // Konto -> Sperren der letzten 24 Stunden
	good     map[string]map[string]time.Time // Konto -> Adresse -> letzte erfolgreiche Anmeldung

	slots map[string]*limSlot // Adresse -> laufende Prüfung
}

type limSlot struct {
	ch chan struct{}
	n  int
}

const (
	limWindow    = 10 * time.Minute
	limMax       = 10
	accWindow    = time.Hour
	accMax       = 20
	goodKeep     = 30 * 24 * time.Hour
	strikeWindow = 24 * time.Hour
	limMaxKeys   = 100000 // Obergrenze je Tabelle, auch unter Dauerbeschuss
)

// limPause: Wartezeit nach jedem Fehlversuch (Variable nur, damit Tests schneller laufen).
var limPause = 2 * time.Second

var lockSteps = []time.Duration{10 * time.Minute, time.Hour, 6 * time.Hour, 24 * time.Hour}

func newLimiter() *limiter {
	return &limiter{fails: map[string][]time.Time{}, who: map[string]string{}, until: map[string]time.Time{},
		stks: map[string][]time.Time{}, accFails: map[string][]time.Time{}, accUntil: map[string]time.Time{},
		accStks: map[string][]time.Time{}, good: map[string]map[string]time.Time{}, slots: map[string]*limSlot{},
		swept: time.Now()}
}

// prune entfernt Zeitpunkte vor cut (Liste ist aufsteigend sortiert).
func prune(f []time.Time, cut time.Time) []time.Time {
	i := 0
	for i < len(f) && f[i].Before(cut) {
		i++
	}
	return f[i:]
}

// sweep räumt (höchstens einmal je Minute) verjährte Einträge ab; sonst wüchsen die
// Tabellen mit jeder Adresse, die je einen Fehlversuch hatte. Nur mit gehaltener Sperre.
func (l *limiter) sweep(now time.Time) {
	if now.Sub(l.swept) < time.Minute {
		return
	}
	l.swept = now
	cut := now.Add(-limWindow)
	for k, f := range l.fails {
		if len(f) == 0 || f[len(f)-1].Before(cut) {
			delete(l.fails, k)
			if l.until[k].Before(now) {
				delete(l.who, k)
			}
		}
	}
	for k, t := range l.until {
		if t.Before(now) {
			delete(l.until, k)
		}
	}
	for k, s := range l.stks {
		if s = prune(s, now.Add(-strikeWindow)); len(s) == 0 {
			delete(l.stks, k)
		} else {
			l.stks[k] = s
		}
	}
	for k, f := range l.accFails {
		if f = prune(f, now.Add(-accWindow)); len(f) == 0 {
			delete(l.accFails, k)
		} else {
			l.accFails[k] = f
		}
	}
	for k, t := range l.accUntil {
		if t.Before(now) {
			delete(l.accUntil, k)
		}
	}
	for k, s := range l.accStks {
		if s = prune(s, now.Add(-strikeWindow)); len(s) == 0 {
			delete(l.accStks, k)
		} else {
			l.accStks[k] = s
		}
	}
	for u, m := range l.good {
		for k, t := range m {
			if now.Sub(t) > goodKeep {
				delete(m, k)
			}
		}
		if len(m) == 0 {
			delete(l.good, u)
		}
	}
}

// strike verhängt eine Sperre, deren Dauer mit jeder Sperre binnen 24 Stunden wächst.
func strike(stks map[string][]time.Time, key string, now time.Time) time.Time {
	s := append(prune(stks[key], now.Add(-strikeWindow)), now)
	stks[key] = s
	return now.Add(lockSteps[min(len(s), len(lockSteps))-1])
}

// slot reserviert die Prüfung für eine Adresse; weitere Versuche derselben Adresse
// warten, bis der laufende (samt Pause nach einem Fehlschlag) beendet ist.
func (l *limiter) slot(ip string) (release func()) {
	k := limKey(ip)
	l.mu.Lock()
	s := l.slots[k]
	if s == nil {
		s = &limSlot{ch: make(chan struct{}, 1)}
		l.slots[k] = s
	}
	s.n++
	l.mu.Unlock()
	s.ch <- struct{}{}
	return func() {
		<-s.ch
		l.mu.Lock()
		if s.n--; s.n == 0 {
			delete(l.slots, k)
		}
		l.mu.Unlock()
	}
}

// blocked meldet, ob die Adresse gesperrt ist.
func (l *limiter) blocked(ip string) bool {
	_, b := l.blockedFor(ip)
	return b
}

// blockedFor meldet zusätzlich, wie lange die Sperre noch dauert.
func (l *limiter) blockedFor(ip string) (time.Duration, bool) {
	k := limKey(ip)
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	l.sweep(now)
	f := prune(l.fails[k], now.Add(-limWindow))
	if len(f) == 0 {
		delete(l.fails, k)
	} else {
		l.fails[k] = f
	}
	if len(f) >= limMax && !l.until[k].After(now) {
		// (Zähler ohne Sperrzeit, etwa nach einem Neustart der Zählung) – Sperre jetzt verhängen
		l.until[k] = strike(l.stks, k, now)
	}
	if t := l.until[k]; t.After(now) {
		return t.Sub(now), true
	}
	return 0, false
}

// accountBlocked meldet, ob das Konto für diese Adresse gesperrt ist. Adressen im eigenen
// Netz und solche, von denen sich das Konto zuletzt erfolgreich angemeldet hat, sind ausgenommen.
func (l *limiter) accountBlocked(user, ip string) bool {
	if user == "" {
		return false
	}
	user = normAddr(user)
	k := limKey(ip)
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	if !l.accUntil[user].After(now) {
		return false
	}
	if t, ok := l.good[user][k]; ok && now.Sub(t) < goodKeep {
		return false
	}
	if a, err := netip.ParseAddr(ip); err == nil {
		a = a.Unmap()
		if a.IsLoopback() || a.IsPrivate() || a.IsLinkLocalUnicast() {
			return false
		}
	}
	return true
}

// failLogin zählt einen Fehlversuch für Adresse und (bekanntes) Konto und wartet danach
// die Pause ab. user ist leer, wenn es das Konto nicht gibt; who erscheint in der Übersicht.
func (l *limiter) failLogin(ip, user, who string) {
	k := limKey(ip)
	user = normAddr(user)
	l.mu.Lock()
	now := time.Now()
	l.sweep(now)
	if len(l.fails) < limMaxKeys || l.fails[k] != nil {
		f := prune(l.fails[k], now.Add(-limWindow))
		if len(f) >= 2*limMax { // je Schlüssel begrenzt, auch unter Dauerbeschuss
			f = f[len(f)-2*limMax+1:]
		}
		l.fails[k] = append(f, now)
		if who != "" {
			l.who[k] = who
		}
		if len(l.fails[k]) >= limMax && !l.until[k].After(now) {
			l.until[k] = strike(l.stks, k, now)
			log.Printf("anmeldung: Adresse %s gesperrt bis %s (%d Fehlversuche)", k, l.until[k].Format("15:04"), len(l.fails[k]))
		}
	}
	if user != "" && (len(l.accFails) < limMaxKeys || l.accFails[user] != nil) {
		f := prune(l.accFails[user], now.Add(-accWindow))
		if len(f) >= 2*accMax {
			f = f[len(f)-2*accMax+1:]
		}
		l.accFails[user] = append(f, now)
		if len(l.accFails[user]) >= accMax && !l.accUntil[user].After(now) {
			l.accUntil[user] = strike(l.accStks, user, now)
			log.Printf("anmeldung: Konto %s für fremde Adressen gesperrt bis %s (%d Fehlversuche in einer Stunde, verteilter Angriff?) – eigene Geräte arbeiten weiter",
				user, l.accUntil[user].Format("15:04"), len(l.accFails[user]))
		}
	}
	l.mu.Unlock()
	time.Sleep(limPause)
}

// failAs und fail: Fehlversuch nur für die Adresse (Konto unbekannt oder nicht betroffen).
func (l *limiter) failAs(ip, who string) { l.failLogin(ip, "", who) }
func (l *limiter) fail(ip string)        { l.failLogin(ip, "", "") }

// okAs merkt sich eine erfolgreiche Anmeldung: diese Adresse bleibt für das Konto auch
// während einer Kontosperre zugelassen.
func (l *limiter) okAs(ip, user string) {
	user = normAddr(user)
	k := limKey(ip)
	l.mu.Lock()
	defer l.mu.Unlock()
	m := l.good[user]
	if m == nil {
		if len(l.good) >= 10000 {
			return
		}
		m = map[string]time.Time{}
		l.good[user] = m
	}
	if _, ok := m[k]; !ok && len(m) >= 50 {
		// älteste Adresse ersetzen
		var oldest string
		for a, t := range m {
			if oldest == "" || t.Before(m[oldest]) {
				oldest = a
			}
		}
		delete(m, oldest)
	}
	m[k] = time.Now()
}

// lockInfo beschreibt eine gesperrte Adresse oder ein gesperrtes Konto (für die Weboberfläche).
type lockInfo struct {
	Key   string // Adresse/Netz oder "Konto <adresse>"
	Fails int
	Until time.Time
	Who   string // zuletzt versuchter Nutzer
}

const accountLockPrefix = "Konto "

// locked listet die derzeit gesperrten Adressen und Konten.
func (l *limiter) locked() []lockInfo {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	var out []lockInfo
	keys := map[string]bool{}
	for k, t := range l.until {
		if t.After(now) {
			keys[k] = true
		}
	}
	for k, f := range l.fails {
		if len(prune(f, now.Add(-limWindow))) >= limMax {
			keys[k] = true
		}
	}
	for k := range keys {
		f := prune(l.fails[k], now.Add(-limWindow))
		until := l.until[k]
		if !until.After(now) && len(f) >= limMax {
			until = f[len(f)-limMax].Add(limWindow)
		}
		out = append(out, lockInfo{Key: k, Fails: len(f), Until: until, Who: l.who[k]})
	}
	for u, t := range l.accUntil {
		if t.After(now) {
			out = append(out, lockInfo{Key: accountLockPrefix + u, Fails: len(prune(l.accFails[u], now.Add(-accWindow))), Until: t,
				Who: "nur fremde Adressen gesperrt"})
		}
	}
	slices.SortFunc(out, func(a, b lockInfo) int { return strings.Compare(a.Key, b.Key) })
	return out
}

// unlock hebt die Sperre einer Adresse oder eines Kontos (Schlüssel wie in locked) auf.
func (l *limiter) unlock(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if u, ok := strings.CutPrefix(key, accountLockPrefix); ok {
		_, had := l.accUntil[u]
		delete(l.accUntil, u)
		delete(l.accFails, u)
		delete(l.accStks, u)
		return had
	}
	_, f := l.fails[key]
	_, t := l.until[key]
	delete(l.fails, key)
	delete(l.who, key)
	delete(l.until, key)
	delete(l.stks, key)
	return f || t
}
