// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Msg ist ein Indexeintrag einer Nachricht; der Inhalt liegt als <uid>.eml daneben.
type Msg struct {
	UID   uint32    `json:"uid"`
	Flags []string  `json:"flags,omitempty"`
	Date  time.Time `json:"date"`
	Size  int64     `json:"size"`
	mod   uint64    // Änderungszähler, für Flag-Updates an verbundene Clients
}

type mbIndex struct {
	UIDValidity uint32 `json:"uidvalidity"`
	UIDNext     uint32 `json:"uidnext"`
	Msgs        []*Msg `json:"msgs"`
}

type Mailbox struct {
	mu   sync.Mutex
	name string
	dir  string
	idx  mbIndex
	seq  uint64
	subs map[chan struct{}]struct{}
	gone bool
}

var (
	uidvMu   sync.Mutex
	uidvLast uint32
)

func newUIDValidity() uint32 {
	uidvMu.Lock()
	defer uidvMu.Unlock()
	v := uint32(time.Now().Unix())
	if v <= uidvLast {
		v = uidvLast + 1
	}
	uidvLast = v
	return v
}

func (m *Mailbox) msgPath(uid uint32) string {
	return filepath.Join(m.dir, strconv.FormatUint(uint64(uid), 10)+".eml")
}

func (m *Mailbox) saveLocked() error {
	b, err := json.Marshal(&m.idx)
	if err != nil {
		return err
	}
	return writeFileAtomic(filepath.Join(m.dir, "index.json"), b, 0o600)
}

func (m *Mailbox) changedLocked() {
	for ch := range m.subs {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}

func (m *Mailbox) findLocked(uid uint32) *Msg {
	i := sort.Search(len(m.idx.Msgs), func(i int) bool { return m.idx.Msgs[i].UID >= uid })
	if i < len(m.idx.Msgs) && m.idx.Msgs[i].UID == uid {
		return m.idx.Msgs[i]
	}
	return nil
}

// Get liefert eine Kopie des Indexeintrags.
func (m *Mailbox) Get(uid uint32) (Msg, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p := m.findLocked(uid)
	if p == nil {
		return Msg{}, false
	}
	c := *p
	c.Flags = slices.Clone(p.Flags)
	return c, true
}

func (m *Mailbox) Read(uid uint32) ([]byte, error) { return os.ReadFile(m.msgPath(uid)) }

func (m *Mailbox) Append(raw []byte, flags []string, date time.Time) (uint32, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.gone {
		return 0, errors.New("mailbox deleted")
	}
	uid := m.idx.UIDNext
	if err := writeFileAtomic(m.msgPath(uid), raw, 0o600); err != nil {
		return 0, err
	}
	m.idx.UIDNext++
	m.seq++
	m.idx.Msgs = append(m.idx.Msgs, &Msg{UID: uid, Flags: slices.Clone(flags), Date: date, Size: int64(len(raw)), mod: m.seq})
	if err := m.saveLocked(); err != nil {
		return 0, err
	}
	m.changedLocked()
	return uid, nil
}

// Store ändert Flags: op ist '+', '-' oder '=' (ersetzen).
func (m *Mailbox) Store(uids []uint32, op byte, flags []string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	changed := false
	for _, uid := range uids {
		p := m.findLocked(uid)
		if p == nil {
			continue
		}
		nf := slices.Clone(p.Flags)
		switch op {
		case '=':
			nf = slices.Clone(flags)
		case '+':
			for _, f := range flags {
				if !slices.Contains(nf, f) {
					nf = append(nf, f)
				}
			}
		case '-':
			nf = slices.DeleteFunc(nf, func(f string) bool { return slices.Contains(flags, f) })
		}
		slices.Sort(nf)
		nf = slices.Compact(nf)
		if !slices.Equal(nf, p.Flags) {
			m.seq++
			p.Flags, p.mod = nf, m.seq
			changed = true
		}
	}
	if !changed {
		return nil
	}
	m.changedLocked()
	return m.saveLocked()
}

// Remove löscht alle Nachrichten endgültig, für die pred wahr ist.
func (m *Mailbox) Remove(pred func(*Msg) bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	var keep []*Msg
	n := 0
	for _, p := range m.idx.Msgs {
		if pred(p) {
			os.Remove(m.msgPath(p.UID))
			n++
		} else {
			keep = append(keep, p)
		}
	}
	if n == 0 {
		return nil
	}
	m.idx.Msgs = keep
	m.seq++
	m.changedLocked()
	return m.saveLocked()
}

func loadMailbox(name, dir string) (*Mailbox, error) {
	m := &Mailbox{name: name, dir: dir, subs: map[chan struct{}]struct{}{}}
	b, err := os.ReadFile(filepath.Join(dir, "index.json"))
	if err == nil {
		err = json.Unmarshal(b, &m.idx)
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("%s: %w", dir, err)
	}
	if m.idx.UIDValidity == 0 {
		m.idx.UIDValidity, m.idx.UIDNext = newUIDValidity(), 1
	}
	// Index mit den vorhandenen Dateien abgleichen (robust gegen Abstürze).
	onDisk := map[uint32]int64{}
	ents, _ := os.ReadDir(dir)
	for _, e := range ents {
		if n, ok := strings.CutSuffix(e.Name(), ".eml"); ok {
			if uid, err := strconv.ParseUint(n, 10, 32); err == nil && uid > 0 {
				if fi, err := e.Info(); err == nil {
					onDisk[uint32(uid)] = fi.Size()
				}
			}
		}
	}
	dirty := false
	m.idx.Msgs = slices.DeleteFunc(m.idx.Msgs, func(p *Msg) bool {
		_, ok := onDisk[p.UID]
		delete(onDisk, p.UID)
		dirty = dirty || !ok
		return !ok
	})
	for uid, size := range onDisk {
		m.idx.Msgs = append(m.idx.Msgs, &Msg{UID: uid, Date: time.Now(), Size: size})
		dirty = true
	}
	slices.SortFunc(m.idx.Msgs, func(a, b *Msg) int { return int(int64(a.UID) - int64(b.UID)) })
	if n := len(m.idx.Msgs); n > 0 && m.idx.Msgs[n-1].UID >= m.idx.UIDNext {
		m.idx.UIDNext = m.idx.Msgs[n-1].UID + 1
		dirty = true
	}
	if dirty || errors.Is(err, os.ErrNotExist) {
		if err := m.saveLocked(); err != nil {
			return nil, err
		}
	}
	return m, nil
}

// UserStore verwaltet alle Postfächer (Ordner) eines Nutzers.
type UserStore struct {
	mu    sync.Mutex
	dir   string
	boxes map[string]*Mailbox
}

// Standardordner mit SPECIAL-USE-Kennzeichen (RFC 6154), die iOS Mail automatisch zuordnet.
var specialUse = map[string]string{
	"Sent": `\Sent`, "Drafts": `\Drafts`, "Trash": `\Trash`, "Junk": `\Junk`, "Archive": `\Archive`,
}
var defaultBoxes = []string{"INBOX", "Sent", "Drafts", "Trash", "Junk", "Archive"}

func canonBox(name string) (string, bool) {
	name = strings.TrimSuffix(name, "/")
	if strings.EqualFold(name, "INBOX") {
		return "INBOX", true
	}
	if name == "" || len(name) > 200 {
		return "", false
	}
	for _, seg := range strings.Split(name, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return "", false
		}
	}
	for i := 0; i < len(name); i++ {
		if name[i] < 0x20 || name[i] == 0x7f || name[i] == '\\' || name[i] == '*' || name[i] == '%' {
			return "", false
		}
	}
	if len(name) > 6 && strings.EqualFold(name[:6], "INBOX/") {
		name = "INBOX" + name[5:]
	}
	return name, true
}

type MailStore struct {
	mu    sync.Mutex
	root  string
	users map[string]*UserStore
}

func newMailStore(root string) *MailStore {
	return &MailStore{root: root, users: map[string]*UserStore{}}
}

// User öffnet den Speicher eines Nutzers. addr muss eine bereits geprüfte,
// existierende Nutzeradresse sein; sie wird zusätzlich kodiert, damit kein
// Zeichen daraus als Pfadbestandteil wirken kann.
func (ms *MailStore) User(addr string) (*UserStore, error) {
	addr = normAddr(addr)
	ms.mu.Lock()
	defer ms.mu.Unlock()
	if us := ms.users[addr]; us != nil {
		return us, nil
	}
	us := &UserStore{dir: filepath.Join(ms.root, url.PathEscape(addr)), boxes: map[string]*Mailbox{}}
	if err := os.MkdirAll(us.dir, 0o700); err != nil {
		return nil, err
	}
	ents, err := os.ReadDir(us.dir)
	if err != nil {
		return nil, err
	}
	for _, e := range ents {
		if !e.IsDir() {
			continue
		}
		name, err := url.PathUnescape(e.Name())
		if err != nil {
			continue
		}
		mb, err := loadMailbox(name, filepath.Join(us.dir, e.Name()))
		if err != nil {
			return nil, err
		}
		us.boxes[name] = mb
	}
	for _, name := range defaultBoxes {
		if us.boxes[name] == nil {
			if _, err := us.createLocked(name); err != nil {
				return nil, err
			}
		}
	}
	ms.users[addr] = us
	return us, nil
}

func (us *UserStore) boxDir(name string) string { return filepath.Join(us.dir, url.PathEscape(name)) }

func (us *UserStore) createLocked(name string) (*Mailbox, error) {
	dir := us.boxDir(name)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	mb, err := loadMailbox(name, dir)
	if err != nil {
		return nil, err
	}
	us.boxes[name] = mb
	return mb, nil
}

func (us *UserStore) Get(name string) *Mailbox {
	name, ok := canonBox(name)
	if !ok {
		return nil
	}
	us.mu.Lock()
	defer us.mu.Unlock()
	return us.boxes[name]
}

func (us *UserStore) List() []string {
	us.mu.Lock()
	defer us.mu.Unlock()
	out := make([]string, 0, len(us.boxes))
	for n := range us.boxes {
		out = append(out, n)
	}
	slices.Sort(out)
	return out
}

func (us *UserStore) Create(name string) error {
	name, ok := canonBox(name)
	if !ok {
		return errors.New("invalid mailbox name")
	}
	us.mu.Lock()
	defer us.mu.Unlock()
	if us.boxes[name] != nil {
		return errors.New("mailbox already exists")
	}
	// Fehlende übergeordnete Ordner werden mit angelegt (RFC 3501, 6.3.3).
	segs := strings.Split(name, "/")
	for i := range segs {
		n := strings.Join(segs[:i+1], "/")
		if us.boxes[n] != nil {
			continue
		}
		if len(us.boxes) >= 1000 {
			return errors.New("too many mailboxes")
		}
		if _, err := us.createLocked(n); err != nil {
			return err
		}
	}
	return nil
}

func (us *UserStore) hasChildrenLocked(name string) bool {
	for n := range us.boxes {
		if strings.HasPrefix(n, name+"/") {
			return true
		}
	}
	return false
}

func (us *UserStore) HasChildren(name string) bool {
	us.mu.Lock()
	defer us.mu.Unlock()
	return us.hasChildrenLocked(name)
}

func (us *UserStore) Delete(name string) error {
	name, ok := canonBox(name)
	us.mu.Lock()
	defer us.mu.Unlock()
	mb := us.boxes[name]
	switch {
	case !ok || mb == nil:
		return errors.New("no such mailbox")
	case name == "INBOX":
		return errors.New("INBOX cannot be deleted")
	case us.hasChildrenLocked(name):
		return errors.New("mailbox has child mailboxes")
	}
	mb.mu.Lock()
	mb.gone = true
	mb.idx.Msgs = nil
	mb.seq++
	mb.changedLocked()
	err := os.RemoveAll(mb.dir)
	mb.mu.Unlock()
	delete(us.boxes, name)
	return err
}

func (us *UserStore) Rename(from, to string) error {
	from, ok1 := canonBox(from)
	to, ok2 := canonBox(to)
	us.mu.Lock()
	defer us.mu.Unlock()
	switch {
	case !ok1 || !ok2 || us.boxes[from] == nil:
		return errors.New("no such mailbox")
	case from == "INBOX":
		return errors.New("INBOX cannot be renamed")
	case us.boxes[to] != nil:
		return errors.New("target mailbox exists")
	case strings.HasPrefix(to, from+"/"):
		return errors.New("cannot move a mailbox into itself")
	}
	var names []string
	for n := range us.boxes {
		if n == from || strings.HasPrefix(n, from+"/") {
			names = append(names, n)
		}
	}
	for _, n := range names {
		nn := to + n[len(from):]
		mb := us.boxes[n]
		mb.mu.Lock()
		newDir := us.boxDir(nn)
		err := os.Rename(mb.dir, newDir)
		if err == nil {
			mb.dir, mb.name = newDir, nn
		}
		mb.mu.Unlock()
		if err != nil {
			return err
		}
		delete(us.boxes, n)
		us.boxes[nn] = mb
	}
	return nil
}

// Snapshot liefert UIDVALIDITY und eine Kopie aller Indexeinträge.
func (m *Mailbox) Snapshot() (uidv uint32, msgs []Msg) {
	m.mu.Lock()
	defer m.mu.Unlock()
	msgs = make([]Msg, len(m.idx.Msgs))
	for i, p := range m.idx.Msgs {
		msgs[i] = *p
		msgs[i].Flags = slices.Clone(p.Flags)
	}
	return m.idx.UIDValidity, msgs
}

func (m *Mailbox) Name() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.name
}
