// Package tui implements `cloak manage`, a small terminal UI for browsing and
// editing projects, environments and values.
//
// It is built on golang.org/x/term and ANSI escapes rather than a TUI
// framework: frameworks such as Bubble Tea v1 query the terminal from an
// init() in every process that links them, which would affect `cloak run`.
package tui

import (
	"bufio"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/term"

	"github.com/MayR-Labs/cloak-go/internal/vault"
)

type screen int

const (
	screenProjects screen = iota
	screenEnvs
	screenKeys
	screenMembers
)

type inputMode int

const (
	inputNone inputMode = iota
	inputNewKey
	inputValue
	inputNewEnv
	inputConfirmDelete
	inputChooseGlobal // "use the global value or a custom one?"
)

// linkPrompt is what you type as a value to link it to another value
const linkPrompt = "@@"

// picker is a list overlay used to choose a link target
type picker struct {
	title  string
	items  []string
	cursor int
	onPick func(i int)
}

// ANSI styling
const (
	reset  = "\033[0m"
	bold   = "\033[1m"
	dim    = "\033[2m"
	blue   = "\033[1;34m"
	green  = "\033[1;32m"
	red    = "\033[31m"
	yellow = "\033[33m"
)

type key struct {
	name string // up, down, left, right, enter, esc, backspace, ctrl+c, or "" for a rune
	r    rune
}

type model struct {
	s        *vault.Session
	screen   screen
	projects []vault.Project
	project  *vault.Project
	envs     []string
	env      string
	keys     []vault.KeyInfo
	members  []vault.Member
	revealed map[string]string
	cursor   int

	globals *vault.Project
	picker  *picker
	onSet   func(p *vault.Project, key string)

	mode     inputMode
	prompt   string
	buffer   []rune
	hidden   bool
	editKey  string
	status   string
	isError  bool
	quitting bool
}

// Run starts the TUI. It closes itself after idle without a keypress.
// start and env optionally open a project directly. onSet, if not nil, is
// called after a value is added or linked (to declare it in .cloak.yaml).
func Run(s *vault.Session, start *vault.Project, env string, idle time.Duration, onSet func(p *vault.Project, key string)) error {
	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) {
		return fmt.Errorf("cloak manage needs an interactive terminal")
	}
	m := &model{s: s, revealed: map[string]string{}, onSet: onSet}
	if err := m.loadProjects(); err != nil {
		return err
	}
	g, err := s.Globals()
	if err != nil {
		return err
	}
	m.globals = g
	if start != nil {
		m.openProject(start)
		if env != "" {
			m.openEnv(env)
		}
	}

	state, err := term.MakeRaw(fd)
	if err != nil {
		return fmt.Errorf("failed to enter raw mode: %w", err)
	}
	out := bufio.NewWriter(os.Stdout)
	fmt.Fprint(out, "\033[?1049h\033[?25l") // alternate screen, hide cursor
	defer func() {
		fmt.Fprint(out, "\033[?25h\033[?1049l")
		out.Flush()
		_ = term.Restore(fd, state)
	}()

	keys := make(chan key)
	go readKeys(keys)
	timer := time.NewTimer(idle)
	defer timer.Stop()

	for !m.quitting {
		m.render(out)
		out.Flush()
		select {
		case k, ok := <-keys:
			if !ok {
				return nil
			}
			if !timer.Stop() {
				<-timer.C
			}
			timer.Reset(idle)
			m.handle(k)
		case <-timer.C:
			fmt.Fprint(out, "\033[?25h\033[?1049l")
			out.Flush()
			_ = term.Restore(fd, state)
			fmt.Println("🔒 cloak manage closed after being idle")
			os.Exit(0)
		}
	}
	return nil
}

// readKeys decodes raw terminal input into keys
func readKeys(ch chan<- key) {
	defer close(ch)
	buf := make([]byte, 64)
	for {
		n, err := os.Stdin.Read(buf)
		if err != nil {
			return
		}
		b := buf[:n]
		for len(b) > 0 {
			switch {
			case b[0] == 3:
				ch <- key{name: "ctrl+c"}
				b = b[1:]
			case b[0] == '\r' || b[0] == '\n':
				ch <- key{name: "enter"}
				b = b[1:]
			case b[0] == 127 || b[0] == 8:
				ch <- key{name: "backspace"}
				b = b[1:]
			case b[0] == 27 && len(b) >= 3 && (b[1] == '[' || b[1] == 'O'):
				switch b[2] {
				case 'A':
					ch <- key{name: "up"}
				case 'B':
					ch <- key{name: "down"}
				case 'C':
					ch <- key{name: "right"}
				case 'D':
					ch <- key{name: "left"}
				}
				// skip the rest of the sequence (e.g. ESC [ 3 ~)
				i := 2
				for i < len(b) && !(b[i] >= 0x40 && b[i] <= 0x7e) {
					i++
				}
				b = b[min(i+1, len(b)):]
			case b[0] == 27:
				ch <- key{name: "esc"}
				b = b[1:]
			case b[0] < 32:
				b = b[1:] // other control characters are ignored
			default:
				r, size := utf8.DecodeRune(b)
				ch <- key{r: r}
				b = b[size:]
			}
		}
	}
}

func (m *model) setStatus(err error, okMsg string) {
	if err != nil {
		m.status, m.isError = err.Error(), true
		return
	}
	m.status, m.isError = okMsg, false
}

func (m *model) loadProjects() error {
	ps, err := m.s.Projects()
	m.projects = ps
	return err
}

func (m *model) openProject(p *vault.Project) {
	m.project = p
	envs, err := m.s.Environments(p)
	m.envs = envs
	m.screen, m.cursor = screenEnvs, 0
	m.setStatus(err, "")
}

func (m *model) openEnv(env string) {
	m.env = env
	m.revealed = map[string]string{}
	m.cursor = 0
	m.reloadKeys()
	m.screen = screenKeys
}

func (m *model) reloadKeys() {
	keys, err := m.s.Keys(m.project, m.env)
	m.keys = keys
	if m.cursor >= len(keys) {
		m.cursor = max(0, len(keys)-1)
	}
	if err != nil {
		m.setStatus(err, "")
	}
}

func (m *model) listLen() int {
	switch m.screen {
	case screenProjects:
		return len(m.projects) + 1 // Globals first
	case screenEnvs:
		return len(m.envs)
	case screenKeys:
		return len(m.keys)
	case screenMembers:
		return len(m.members)
	}
	return 0
}

func (m *model) startInput(mode inputMode, prompt string, hidden bool) {
	m.mode, m.prompt, m.hidden, m.buffer = mode, prompt, hidden, nil
}

func (m *model) handle(k key) {
	if k.name == "ctrl+c" {
		m.quitting = true
		return
	}
	if m.picker != nil {
		m.handlePicker(k)
		return
	}
	if m.mode != inputNone {
		m.handleInput(k)
		return
	}
	m.handleNav(k)
}

func (m *model) handleInput(k key) {
	if m.mode == inputChooseGlobal {
		switch k.r {
		case 'g', 'G':
			m.mode = inputNone
			m.link(vault.Link{ProjectID: m.globals.ID, Env: vault.GlobalEnv, Key: m.editKey})
		case 'c', 'C':
			m.startInput(inputValue, m.valuePrompt(), true)
		default:
			if k.name == "esc" {
				m.mode = inputNone
				m.setStatus(nil, "Cancelled")
			}
		}
		return
	}
	if m.mode == inputConfirmDelete {
		if k.r == 'y' || k.r == 'Y' {
			err := m.s.Unset(m.project, m.env, m.editKey)
			delete(m.revealed, m.editKey)
			m.setStatus(err, "Deleted "+m.editKey)
			m.reloadKeys()
		} else {
			m.setStatus(nil, "Cancelled")
		}
		m.mode = inputNone
		return
	}
	switch k.name {
	case "esc":
		m.mode, m.buffer = inputNone, nil
		m.setStatus(nil, "Cancelled")
	case "backspace":
		if len(m.buffer) > 0 {
			m.buffer = m.buffer[:len(m.buffer)-1]
		}
	case "enter":
		val := string(m.buffer)
		m.buffer = nil
		mode := m.mode
		m.mode = inputNone
		switch mode {
		case inputNewKey:
			k := strings.TrimSpace(val)
			if err := vault.ValidateKey(k); err != nil {
				m.setStatus(err, "")
				return
			}
			m.editKey = k
			m.askValue()
		case inputValue:
			if strings.TrimSpace(val) == linkPrompt {
				m.startLinkPicker()
				return
			}
			err := m.s.SetValue(m.project, m.env, m.editKey, val)
			if _, shown := m.revealed[m.editKey]; shown && err == nil {
				m.revealed[m.editKey] = val
			}
			m.setStatus(err, "Saved "+m.editKey)
			if err == nil && m.onSet != nil {
				m.onSet(m.project, m.editKey)
			}
			m.reloadKeys()
		case inputNewEnv:
			env := strings.TrimSpace(val)
			if err := vault.ValidateEnv(env); err != nil {
				m.setStatus(err, "")
				return
			}
			m.openEnv(env)
			m.setStatus(nil, "Environment "+env+" is created with its first value (press a)")
		}
	case "":
		m.buffer = append(m.buffer, k.r)
	}
}

func (m *model) requireWrite(action string) bool {
	if m.project.Role.CanWrite() {
		return true
	}
	m.setStatus(fmt.Errorf("you are a %s of this project; editors and owners can %s values", m.project.Role, action), "")
	return false
}

func (m *model) handleNav(k key) {
	n := m.listLen()
	switch {
	case k.r == 'q':
		m.quitting = true
	case k.name == "up" || k.r == 'k':
		if m.cursor > 0 {
			m.cursor--
		}
	case k.name == "down" || k.r == 'j':
		if m.cursor < n-1 {
			m.cursor++
		}
	case k.name == "esc" || k.name == "backspace" || k.name == "left":
		m.status = ""
		switch m.screen {
		case screenEnvs:
			m.screen, m.cursor = screenProjects, 0
			_ = m.loadProjects()
		case screenKeys:
			m.revealed = map[string]string{}
			if m.project.Global {
				m.screen, m.cursor = screenProjects, 0
				_ = m.loadProjects()
			} else {
				m.openProject(m.project)
			}
		case screenMembers:
			m.openProject(m.project)
		}
	case k.name == "enter" || k.name == "right":
		if n == 0 {
			return
		}
		switch m.screen {
		case screenProjects:
			if m.cursor == 0 {
				m.project = m.globals
				m.openEnv(vault.GlobalEnv)
				return
			}
			p := m.projects[m.cursor-1]
			m.openProject(&p)
		case screenEnvs:
			m.openEnv(m.envs[m.cursor])
		case screenKeys:
			m.toggleReveal()
		}
	case m.screen == screenEnvs && k.r == 'n':
		m.startInput(inputNewEnv, "New environment: ", false)
	case m.screen == screenEnvs && k.r == 'm':
		members, err := m.s.Members(m.project)
		sort.Slice(members, func(i, j int) bool { return members[i].Username < members[j].Username })
		m.members = members
		m.screen, m.cursor = screenMembers, 0
		m.setStatus(err, "")
	case m.screen == screenKeys && (k.r == 'r' || k.r == ' '):
		m.toggleReveal()
	case m.screen == screenKeys && k.r == 'a':
		if m.requireWrite("add") {
			m.startInput(inputNewKey, "New key: ", false)
		}
	case m.screen == screenKeys && k.r == 'e' && n > 0:
		if m.requireWrite("edit") {
			m.editKey = m.keys[m.cursor].Key
			m.askValue()
		}
	case m.screen == screenKeys && k.r == 'd' && n > 0:
		if m.requireWrite("delete") {
			m.editKey = m.keys[m.cursor].Key
			m.mode = inputConfirmDelete
		}
	}
}

// valuePrompt explains how to enter a value or link one
func (m *model) valuePrompt() string {
	return fmt.Sprintf("Value for %s (%s to link another value): ", m.editKey, linkPrompt)
}

// askValue offers the global value when one exists with the same name,
// otherwise asks for a value
func (m *model) askValue() {
	if !m.project.Global {
		if ok, _ := m.s.Exists(m.globals, vault.GlobalEnv, m.editKey); ok {
			m.mode = inputChooseGlobal
			return
		}
	}
	m.startInput(inputValue, m.valuePrompt(), true)
}

// startLinkPicker walks project (or Globals) -> environment -> key
func (m *model) startLinkPicker() {
	m.status = ""
	projects, err := m.s.Projects()
	if err != nil {
		m.setStatus(err, "")
		return
	}
	targets := []*vault.Project{m.globals}
	items := []string{"🌐 Globals"}
	for i := range projects {
		targets = append(targets, &projects[i])
		items = append(items, fmt.Sprintf("%s (%s)", projects[i].Name, projects[i].Slug))
	}
	m.picker = &picker{title: "Link " + m.editKey + " to a value in…", items: items, onPick: func(i int) {
		tp := targets[i]
		if tp.Global {
			m.pickKey(tp, vault.GlobalEnv)
			return
		}
		envs, err := m.s.Environments(tp)
		if err != nil || len(envs) == 0 {
			m.picker = nil
			m.setStatus(fmt.Errorf("%s has no values to link to", tp.Name), "")
			return
		}
		m.picker = &picker{title: tp.Name + ": environment", items: envs, onPick: func(j int) {
			m.pickKey(tp, envs[j])
		}}
	}}
}

func (m *model) pickKey(tp *vault.Project, env string) {
	keys, err := m.s.Keys(tp, env)
	if err != nil || len(keys) == 0 {
		m.picker = nil
		m.setStatus(fmt.Errorf("nothing to link to in %s", env), "")
		return
	}
	items := make([]string, len(keys))
	for i, k := range keys {
		items[i] = k.Key
		if k.Link != nil {
			items[i] += "  → " + k.Link.String()
		}
	}
	title := tp.Name + " / " + env + ": key"
	if tp.Global {
		title = "Globals: key"
	}
	m.picker = &picker{title: title, items: items, onPick: func(i int) {
		m.picker = nil
		m.link(vault.Link{ProjectID: tp.ID, Env: env, Key: keys[i].Key})
	}}
	// Preselect a key with the same name
	for i, k := range keys {
		if k.Key == m.editKey {
			m.picker.cursor = i
		}
	}
}

func (m *model) link(target vault.Link) {
	err := m.s.SetLink(m.project, m.env, m.editKey, target)
	delete(m.revealed, m.editKey)
	if err == nil && m.onSet != nil {
		m.onSet(m.project, m.editKey)
	}
	if err == nil {
		keys, _ := m.s.Keys(m.project, m.env)
		for _, k := range keys {
			if k.Key == m.editKey && k.Link != nil {
				m.setStatus(nil, fmt.Sprintf("Linked %s → %s", m.editKey, k.Link))
			}
		}
	} else {
		m.setStatus(err, "")
	}
	m.reloadKeys()
}

func (m *model) handlePicker(k key) {
	p := m.picker
	switch {
	case k.name == "esc" || k.name == "left":
		m.picker = nil
		m.setStatus(nil, "Cancelled")
	case k.name == "up" || k.r == 'k':
		if p.cursor > 0 {
			p.cursor--
		}
	case k.name == "down" || k.r == 'j':
		if p.cursor < len(p.items)-1 {
			p.cursor++
		}
	case k.name == "enter" || k.name == "right":
		p.onPick(p.cursor)
	}
}

func (m *model) toggleReveal() {
	if len(m.keys) == 0 {
		return
	}
	k := m.keys[m.cursor].Key
	if _, ok := m.revealed[k]; ok {
		delete(m.revealed, k)
		return
	}
	v, err := m.s.GetValue(m.project, m.env, k, "manage: reveal")
	if err != nil {
		m.setStatus(err, "")
		return
	}
	m.revealed[k] = v
}

func (m *model) render(w *bufio.Writer) {
	var lines []string
	add := func(s string) { lines = append(lines, s) }
	add(blue + "🧥 cloak manage" + reset + "  " + dim + m.crumbs() + reset)
	add("")

	switch m.screen {
	case screenProjects:
		add(m.row(0, fmt.Sprintf("%-28s %s%s%s", "🌐 Globals", dim, "your values shared by every project", reset)))
		for i, p := range m.projects {
			add(m.row(i+1, fmt.Sprintf("%-28s %s%s · %s%s", p.Name, dim, p.Slug, p.Role, reset)))
		}
		if len(m.projects) == 0 {
			add(dim + "  No projects yet. Run `cloak init` in a project directory." + reset)
		}
	case screenEnvs:
		if len(m.envs) == 0 {
			add(dim + "No environments yet. Press n to create one." + reset)
		}
		for i, e := range m.envs {
			add(m.row(i, e))
		}
	case screenKeys:
		if len(m.keys) == 0 {
			add(dim + "No values in this environment. Press a to add one." + reset)
		}
		width := 10
		for _, k := range m.keys {
			width = max(width, len(k.Key))
		}
		for i, k := range m.keys {
			val := dim + "••••••••" + reset
			if v, ok := m.revealed[k.Key]; ok {
				val = yellow + strings.ReplaceAll(v, "\n", `\n`) + reset
			}
			if k.Link != nil {
				val += blue + "  → " + k.Link.String() + reset
			}
			meta := fmt.Sprintf("%s  %s by %s%s", dim, k.UpdatedAt.Local().Format("2006-01-02 15:04"), k.UpdatedBy, reset)
			add(m.row(i, fmt.Sprintf("%-*s  %s%s", width, k.Key, val, meta)))
		}
	case screenMembers:
		for i, mem := range m.members {
			add(m.row(i, fmt.Sprintf("%-20s %s%s%s", mem.Username, dim, mem.Role, reset)))
		}
		add("")
		add(dim + "Manage access with `cloak access grant|revoke` (owners)." + reset)
	}

	if p := m.picker; p != nil {
		add("")
		add(bold + p.title + reset)
		for i, item := range p.items {
			if i == p.cursor {
				add(green + "  › " + reset + item)
			} else {
				add("    " + item)
			}
		}
	}

	switch m.mode {
	case inputChooseGlobal:
		add("")
		add(bold + fmt.Sprintf("A global %s exists. Use the [g]lobal value, or enter a [c]ustom one? (esc cancels)", m.editKey) + reset)
	case inputNewKey, inputValue, inputNewEnv:
		text := string(m.buffer)
		if m.hidden {
			text = strings.Repeat("•", len(m.buffer))
		}
		add("")
		add(bold + m.prompt + reset + text + "█")
	case inputConfirmDelete:
		add("")
		add(red + fmt.Sprintf("Delete %s from %s? (y/N)", m.editKey, m.env) + reset)
	}
	if m.status != "" {
		color := green
		if m.isError {
			color = red
		}
		add("")
		add(color + m.status + reset)
	}
	add("")
	add(dim + m.help() + reset)

	// Raw mode needs explicit carriage returns
	w.WriteString("\033[H\033[2J")
	w.WriteString(strings.Join(lines, "\r\n"))
}

func (m *model) row(i int, text string) string {
	if i == m.cursor {
		return green + "› " + reset + text
	}
	return "  " + text
}

func (m *model) crumbs() string {
	parts := []string{m.s.Username}
	switch {
	case m.screen == screenProjects || m.project == nil:
	case m.project.Global:
		parts = append(parts, "🌐 Globals")
	default:
		parts = append(parts, m.project.Name)
		if m.screen == screenKeys {
			parts = append(parts, m.env)
		}
	}
	if m.screen == screenMembers {
		parts = append(parts, "members")
	}
	return strings.Join(parts, " › ")
}

func (m *model) help() string {
	if m.picker != nil {
		return "↑/↓ move · enter choose · esc cancel"
	}
	if m.mode == inputValue {
		return "enter save · " + linkPrompt + " links another project's value or a global · esc cancel"
	}
	if m.mode == inputNewKey || m.mode == inputNewEnv {
		return "enter save · esc cancel"
	}
	switch m.screen {
	case screenProjects:
		return "↑/↓ move · enter open (🌐 Globals: values every project can use) · q quit"
	case screenEnvs:
		return "↑/↓ move · enter open · n new environment · m members · esc back · q quit"
	case screenKeys:
		return "↑/↓ move · r/enter reveal · a add · e edit · d delete · esc back · q quit"
	default:
		return "esc back · q quit"
	}
}
