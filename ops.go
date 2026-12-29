// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package main

import (
	"errors"
	"fmt"
	"slices"
	"strings"
)

// Verwaltungsoperationen, gemeinsam genutzt von Kommandozeile und Weboberfläche.

const (
	minPasswordLen = 12
	maxPasswordLen = 256
)

func validatePassword(pw string) error {
	if len([]rune(pw)) < minPasswordLen {
		return fmt.Errorf("das Passwort muss mindestens %d Zeichen lang sein", minPasswordLen)
	}
	if len(pw) > maxPasswordLen {
		return fmt.Errorf("das Passwort darf höchstens %d Zeichen lang sein", maxPasswordLen)
	}
	return nil
}

func cleanName(s string) string {
	s = strings.TrimSpace(sanitizeHeader(s))
	if r := []rune(s); len(r) > 100 {
		s = string(r[:100])
	}
	return s
}

func checkAddr(addr string) error {
	local, dom, ok := splitAddr(addr)
	if !ok || !localRx.MatchString(local) || !domainRx.MatchString(dom) {
		return fmt.Errorf("ungültige Adresse %q", addr)
	}
	return nil
}

func opAddDomain(acc *Accounts, dom string) error {
	dom = strings.ToLower(strings.TrimSpace(dom))
	if !domainRx.MatchString(dom) || len(dom) > 253 {
		return fmt.Errorf("ungültiger Domänenname %q", dom)
	}
	return acc.Update(func(d *accountsData) error {
		if slices.Contains(d.Domains, dom) {
			return errors.New("Domäne existiert bereits")
		}
		d.Domains = append(d.Domains, dom)
		return nil
	})
}

func opDelDomain(acc *Accounts, dom string) error {
	dom = strings.ToLower(strings.TrimSpace(dom))
	return acc.Update(func(d *accountsData) error {
		if !slices.Contains(d.Domains, dom) {
			return errors.New("Domäne existiert nicht")
		}
		for a := range d.Users {
			if strings.HasSuffix(a, "@"+dom) {
				return fmt.Errorf("Domäne hat noch Nutzer (z. B. %s)", a)
			}
		}
		for a := range d.Aliases {
			if strings.HasSuffix(a, "@"+dom) {
				delete(d.Aliases, a)
			}
		}
		d.Domains = slices.DeleteFunc(d.Domains, func(x string) bool { return x == dom })
		return nil
	})
}

func opAddUser(acc *Accounts, addr, name, pw string) error {
	addr = normAddr(addr)
	if err := checkAddr(addr); err != nil {
		return err
	}
	if err := validatePassword(pw); err != nil {
		return err
	}
	_, dom, _ := splitAddr(addr)
	hash := hashPassword(pw)
	return acc.Update(func(d *accountsData) error {
		if !slices.Contains(d.Domains, dom) {
			return fmt.Errorf("Domäne %s ist nicht angelegt", dom)
		}
		if d.Users[addr] != nil {
			return errors.New("Nutzer existiert bereits")
		}
		if _, isAlias := d.Aliases[addr]; isAlias {
			return errors.New("unter dieser Adresse existiert bereits ein Alias")
		}
		d.Users[addr] = &User{Address: addr, Name: cleanName(name), PassHash: hash}
		return nil
	})
}

// updateUser ändert einen bestehenden Nutzer.
func updateUser(acc *Accounts, addr string, fn func(u *User, d *accountsData) error) error {
	addr = normAddr(addr)
	return acc.Update(func(d *accountsData) error {
		u := d.Users[addr]
		if u == nil {
			return fmt.Errorf("Nutzer %q existiert nicht", addr)
		}
		return fn(u, d)
	})
}

func opSetPassword(acc *Accounts, addr, pw string) error {
	if err := validatePassword(pw); err != nil {
		return err
	}
	hash := hashPassword(pw)
	return updateUser(acc, addr, func(u *User, _ *accountsData) error { u.PassHash = hash; return nil })
}

func opSetName(acc *Accounts, addr, name string) error {
	return updateUser(acc, addr, func(u *User, _ *accountsData) error { u.Name = cleanName(name); return nil })
}

func opSetAdmin(acc *Accounts, addr string, on bool) error {
	return updateUser(acc, addr, func(u *User, _ *accountsData) error { u.Admin = on; return nil })
}

func opSetPush(acc *Accounts, addr, url, detail, token string) error {
	url, token = strings.TrimSpace(url), strings.TrimSpace(token)
	if url == "off" {
		url = ""
	}
	if url == "" {
		token = ""
	} else if err := validPushURL(url); err != nil {
		return fmt.Errorf("Push-URL: %v", err)
	}
	if detail == "" {
		detail = "full"
	}
	if !slices.Contains([]string{"full", "sender", "minimal"}, detail) {
		return errors.New("Detailstufe muss full, sender oder minimal sein")
	}
	if len(url) > 500 || len(token) > 200 || token != sanitizeHeader(token) || strings.ContainsAny(token, " ") {
		return errors.New("Push-URL oder Token ungültig")
	}
	return updateUser(acc, addr, func(u *User, _ *accountsData) error {
		u.NtfyURL, u.NtfyToken, u.PushDetail = url, token, detail
		return nil
	})
}

func opDelUser(acc *Accounts, addr string) error {
	addr = normAddr(addr)
	return updateUser(acc, addr, func(_ *User, d *accountsData) error {
		delete(d.Users, addr)
		for a, targets := range d.Aliases {
			if targets = slices.DeleteFunc(targets, func(t string) bool { return t == addr }); len(targets) == 0 {
				delete(d.Aliases, a)
			} else {
				d.Aliases[a] = targets
			}
		}
		return nil
	})
}

func opAddAlias(acc *Accounts, alias, target string) error {
	alias, target = normAddr(alias), normAddr(target)
	i := strings.LastIndex(alias, "@")
	if i < 0 {
		return fmt.Errorf("ungültiger Alias %q", alias)
	}
	dom := alias[i+1:]
	if i > 0 {
		if err := checkAddr(alias); err != nil {
			return err
		}
	}
	if !acc.IsLocalDomain(dom) {
		return fmt.Errorf("Domäne %q ist nicht angelegt", dom)
	}
	if _, ok := acc.User(target); !ok {
		return fmt.Errorf("Ziel %q ist kein Postfach", target)
	}
	return acc.Update(func(d *accountsData) error {
		if d.Users[alias] != nil {
			return errors.New("unter dieser Adresse existiert bereits ein Nutzer")
		}
		if !slices.Contains(d.Aliases[alias], target) {
			d.Aliases[alias] = append(d.Aliases[alias], target)
		}
		return nil
	})
}

func opDelAlias(acc *Accounts, alias string) error {
	alias = normAddr(alias)
	return acc.Update(func(d *accountsData) error {
		if _, ok := d.Aliases[alias]; !ok {
			return errors.New("Alias existiert nicht")
		}
		delete(d.Aliases, alias)
		return nil
	})
}
