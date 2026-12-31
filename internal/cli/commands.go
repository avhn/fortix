// Package cli implements helper-backed commands with secure, attempt-bound credential handling.
package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/avhn/fortix/internal/backend"
	"github.com/avhn/fortix/internal/client"
	"github.com/avhn/fortix/internal/importer"
	"github.com/avhn/fortix/internal/paths"
	"github.com/avhn/fortix/internal/profile"
	"github.com/avhn/fortix/internal/prompt"
	"github.com/avhn/fortix/internal/protocol"
	"github.com/avhn/fortix/internal/secrets"
	"github.com/avhn/fortix/internal/userconfig"
)

// Prompter obtains credentials and explicit consent without exposing secret responses.
// Password must hide input unless stdinLine is explicitly enabled by the caller.
type Prompter interface {
	Password(context.Context, string, bool) (string, error)
	Confirm(context.Context, string) (bool, error)
}

// Options injects socket, preferences, keyring, prompts, and plist conversion for unprivileged tests.
// Nil dependencies use platform implementations; Config bypasses preference loading when supplied.
type Options struct {
	Client    client.Options
	Paths     paths.Override
	Secrets   secrets.Store
	Prompt    Prompter
	Config    *userconfig.Config
	Converter importer.Converter
	Input     *os.File // Input supplies shared JSON and completion fields; nil uses stdin.
}

// command holds validated CLI syntax and non-secret option values for one invocation.
type command struct {
	name                                      string
	ids                                       []string
	all, json, save, yes, apply               bool
	plist                                     string
	output, username, id, nameOverride, merge string
	force                                     bool
	lines                                     int
}

// errFlagParse marks syntax errors already diagnosed by the command flag set.
var errFlagParse = errors.New("flags already diagnosed")

// credential holds a password only for the generation that accepted its answer.
// Keyring passwords are tracked for recovery hints; prompted values wait for connection success.
type credential struct {
	attempt uint64
	secret  string
	keyring bool
	key     string
}

// runner carries invocation-local context, streams, dependencies, and socket ownership.
type runner struct {
	ctx         context.Context
	out, errout io.Writer
	options     Options
	conn        *client.Client
	credentials map[string]credential
}

// RunContext executes one command, returning 0 for success/help, 1 for failure, or 2 for usage.
// It never starts a privileged subprocess; all VPN mutations are typed helper operations.
func RunContext(ctx context.Context, args []string, stdout, stderr io.Writer, options Options) int {
	if len(args) > 0 && (args[0] == "version" || (len(args) > 1 && args[0] == "profile" && args[1] == "validate")) {
		code := runLocal(args, stdout, stderr)
		if code == -1 {
			return 0
		}
		return code
	}
	cmd, err := parseCommand(args, stderr, stdout)
	if errors.Is(err, flag.ErrHelp) {
		return 0
	}
	if err != nil {
		if !errors.Is(err, errFlagParse) {
			_, _ = fmt.Fprintln(stderr, err)
			_ = usage(stderr)
		}
		return 2
	}
	r := runner{ctx: ctx, out: stdout, errout: stderr, options: options}
	if r.options.Secrets == nil {
		r.options.Secrets = secrets.Keyring{}
	}
	if r.options.Prompt == nil {
		r.options.Prompt = prompt.Terminal{Input: options.Input, Output: stderr}
	}
	if err := r.execute(cmd); err != nil {
		return diagnostic(stderr, err)
	}
	return 0
}

// parseCommand validates each command's flags and argument count before any side effects.
// Unknown flags, missing operands, and mutually exclusive selectors are usage errors.
func parseCommand(args []string, output, helpOutput io.Writer) (command, error) {
	c := command{lines: 100}
	if len(args) == 0 {
		return c, errors.New("missing command")
	}
	c.name = args[0]
	rest := args[1:]
	if c.name == "profile" || c.name == "password" || c.name == "import" {
		if len(rest) == 0 {
			return c, errors.New("missing subcommand")
		}
		if rest[0] == "-h" || rest[0] == "--help" {
			_ = usage(helpOutput)
			return c, flag.ErrHelp
		}
		c.name += " " + rest[0]
		rest = rest[1:]
	}
	if c.name == "profile remove" {
		c.name = "profile rm"
	}
	fs := flag.NewFlagSet(c.name, flag.ContinueOnError)
	fs.SetOutput(output)
	count := 1
	syntax := "<id>"
	switch c.name {
	case "up", "down":
		count = -1
		syntax = "<id>... | --all"
		fs.BoolVar(&c.all, "all", false, "select all stored profiles")
		if c.name == "up" {
			fs.BoolVar(&c.save, "save", false, "save prompted passwords in the secure keyring")
		}
	case "status":
		count = 0
		syntax = "[--json]"
		fs.BoolVar(&c.json, "json", false, "print the helper snapshot as JSON")
	case "profile list":
		count = 0
		syntax = ""
	case "profile show", "profile rm", "password set", "password clear":
	case "profile add":
		syntax = "<file>"
	case "profile export":
		count = -1
		syntax = "<id>... [-o FILE] [--force]"
		fs.StringVar(&c.output, "o", "", "write shared JSON to FILE instead of stdout")
		fs.BoolVar(&c.force, "force", false, "replace an existing export file")
	case "profile import":
		syntax = "FILE [--username NAME] [--id ID] [--name NAME] [--merge ID] [--yes]"
		fs.StringVar(&c.username, "username", "", "personal username for new profiles")
		fs.StringVar(&c.id, "id", "", "override the single shared profile id")
		fs.StringVar(&c.nameOverride, "name", "", "override the single shared profile name")
		fs.StringVar(&c.merge, "merge", "", "merge into an existing profile, keeping its username")
		fs.BoolVar(&c.yes, "yes", false, "confirm displayed shared certificate pins without prompting")
	case "logs":
		fs.IntVar(&c.lines, "lines", 100, "number of redacted lines (1 to 500)")
	case "trust":
		fs.BoolVar(&c.yes, "yes", false, "confirm the displayed certificate without prompting")
	case "import forticlient":
		count = 0
		syntax = "[--plist path] [--apply]"
		fs.StringVar(&c.plist, "plist", importer.DefaultPath, "FortiClient plist to read without changing it")
		fs.BoolVar(&c.apply, "apply", false, "install the displayed drafts through the helper")
	case "-h", "--help":
		_ = usage(helpOutput)
		return c, flag.ErrHelp
	default:
		return c, errors.New("unknown command")
	}
	var flagOutput bytes.Buffer
	fs.SetOutput(&flagOutput)
	fs.Usage = func() {
		_, _ = fmt.Fprintf(&flagOutput, "usage: fortix %s %s\n", c.name, syntax)
		fs.PrintDefaults()
		if c.name == "trust" {
			_, _ = fmt.Fprintln(&flagOutput, "Capture a fresh certificate rejection, display its identity, and confirm the pin. A rejected attempt is restarted; active tunnels are not interrupted.")
			_, _ = fmt.Fprintln(&flagOutput, "trust reconnects and may send a push approval")
		}
	}
	ordered, err := orderFlags(rest, fs)
	if err != nil {
		return c, err
	}
	if err := fs.Parse(ordered); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			_, _ = io.Copy(helpOutput, &flagOutput)
			return c, err
		}
		_, _ = io.Copy(output, &flagOutput)
		return c, errors.Join(errFlagParse, err)
	}
	c.ids = fs.Args()
	if count >= 0 && len(c.ids) != count {
		return c, errors.New("incorrect argument count")
	}
	if count == -1 && ((c.all && len(c.ids) != 0) || (!c.all && len(c.ids) == 0)) {
		return c, errors.New("choose ids or --all")
	}
	if (c.id != "" && !profile.ValidID(c.id)) || (c.merge != "" && !profile.ValidID(c.merge)) {
		return c, errors.New("invalid import profile id")
	}
	if c.merge != "" && c.id != "" && c.id != c.merge {
		return c, errors.New("--id must match --merge")
	}
	if c.lines < 1 || c.lines > 500 {
		return c, errors.New("lines must be between 1 and 500")
	}
	if count == -1 || strings.HasSuffix(c.name, " show") || strings.HasSuffix(c.name, " rm") || strings.HasPrefix(c.name, "password ") || c.name == "trust" || c.name == "logs" {
		seen := make(map[string]bool)
		for _, id := range c.ids {
			if !profile.ValidID(id) {
				return c, fmt.Errorf("invalid profile id %q", id)
			}
			if seen[id] {
				return c, fmt.Errorf("duplicate profile id %q", id)
			}
			seen[id] = true
		}
	}
	return c, nil
}

// orderFlags permits documented flags before or after operands while preserving -- semantics.
// Value flags consume exactly one following argument; unknown flags are left for flag diagnostics.
func orderFlags(args []string, fs *flag.FlagSet) ([]string, error) {
	var flags, operands []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			operands = append(operands, args[i+1:]...)
			break
		}
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			operands = append(operands, arg)
			continue
		}
		flags = append(flags, arg)
		name, _, hasValue := strings.Cut(strings.TrimLeft(arg, "-"), "=")
		f := fs.Lookup(name)
		if f == nil || hasValue {
			continue
		}
		boolean, ok := f.Value.(interface{ IsBoolFlag() bool })
		if ok && boolean.IsBoolFlag() {
			continue
		}
		i++
		if i == len(args) {
			return nil, errors.New("missing flag value")
		}
		flags = append(flags, args[i])
	}
	return append(append(flags, "--"), operands...), nil
}

// connect opens one authenticated helper connection with a bounded handshake.
func (r *runner) connect() error {
	options := r.options.Client
	options.DiscardLogs = true
	conn, err := client.Dial(r.ctx, options)
	if err != nil {
		return err
	}
	r.conn = conn
	return nil
}

// call bounds each helper response wait to ten seconds and preserves the invocation context.
func (r *runner) call(request protocol.Request, dst any) error {
	ctx, cancel := context.WithTimeout(r.ctx, 10*time.Second)
	defer cancel()
	return r.conn.Call(ctx, request, dst)
}

// execute routes local secrets/import previews separately from helper-backed operations.
// The connection is closed on all paths; output and storage failures propagate as failure status.
func (r *runner) execute(c command) error {
	if strings.HasPrefix(c.name, "password ") {
		return r.password(c)
	}
	if c.name == "import forticlient" {
		return r.importProfiles(c)
	}
	if c.name == "profile import" {
		return r.importShared(c)
	}
	// Decode before dialing so malformed local files are reported even when the helper is offline.
	var data json.RawMessage
	if c.name == "profile add" {
		p, err := readProfile(c.ids[0])
		if err != nil {
			return err
		}
		data, err = json.Marshal(p)
		if err != nil {
			return err
		}
	}
	if err := r.connect(); err != nil {
		return err
	}
	defer func() { _ = r.conn.Close() }()
	switch c.name {
	case "status":
		return r.status(c.json)
	case "profile list":
		var entries []profileState
		if err := r.call(protocol.Request{Op: "profile.list"}, &entries); err != nil {
			return err
		}
		if len(entries) == 0 {
			_, err := fmt.Fprintln(r.errout, "no profiles")
			return err
		}
		for _, entry := range entries {
			if _, err := fmt.Fprintf(r.out, "%s\t%s\n", entry.Profile, entry.State); err != nil {
				return err
			}
		}
		return nil
	case "profile export":
		return r.exportShared(c)
	case "profile show":
		var p json.RawMessage
		if err := r.call(protocol.Request{Op: "profile.get", Profile: c.ids[0]}, &p); err != nil {
			return err
		}
		return writeJSON(r.out, p)
	case "profile add":
		return r.call(protocol.Request{Op: "profile.put", ProfileJSON: data}, nil)
	case "profile rm":
		return r.call(protocol.Request{Op: "profile.delete", Profile: c.ids[0]}, nil)
	case "down":
		return r.down(c)
	case "logs":
		var lines []string
		if err := r.call(protocol.Request{Op: "logs", Profile: c.ids[0], Lines: c.lines}, &lines); err != nil {
			return err
		}
		for _, line := range lines {
			if _, err := fmt.Fprintln(r.out, line); err != nil {
				return err
			}
		}
		return nil
	case "up", "trust":
		return r.up(c)
	}
	return errors.New("unknown command")
}

// readProfile decodes a strict profile from a file and propagates open, read, and close failures.
func readProfile(path string) (*profile.Profile, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	p, err := profile.Decode(f)
	return p, errors.Join(err, f.Close())
}

// writeJSON emits an indented non-secret value, reporting serialization and output errors.
func writeJSON(out io.Writer, value any) error {
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	return enc.Encode(value)
}

// profileState is the helper's public profile-list entry, not a full stored profile.
type profileState struct {
	Profile string `json:"profile"`
	State   string `json:"state"`
}

// statusEntry decodes every status field without importing privileged helper implementation.
type statusEntry struct {
	Wanted         bool      `json:"wanted"`
	Initiated      bool      `json:"initiated"`
	CleanupPending bool      `json:"cleanup_pending"`
	Profile        string    `json:"profile"`
	State          string    `json:"state"`
	Detail         string    `json:"detail"`
	Attempt        uint64    `json:"attempt"`
	Interface      string    `json:"interface"`
	LocalIP        string    `json:"local_ip"`
	Since          time.Time `json:"since"`
}

// status prints the full snapshot as JSON or the requested human-readable table.
func (r *runner) status(asJSON bool) error {
	var entries []statusEntry
	if err := r.call(protocol.Request{Op: "status"}, &entries); err != nil {
		return err
	}
	if asJSON {
		return writeJSON(r.out, entries)
	}
	table := tabwriter.NewWriter(r.out, 0, 4, 2, ' ', 0)
	if _, err := fmt.Fprintln(table, "PROFILE\tSTATE\tINTERFACE\tLOCAL IP\tSINCE\tDETAIL"); err != nil {
		return err
	}
	for _, entry := range entries {
		since := "-"
		if !entry.Since.IsZero() {
			since = entry.Since.Format(time.RFC3339)
		}
		if _, err := fmt.Fprintf(table, "%s\t%s\t%s\t%s\t%s\t%s\n", entry.Profile, entry.State, dash(entry.Interface), dash(entry.LocalIP), since, entry.Detail); err != nil {
			return err
		}
	}
	return table.Flush()
}

// dash renders an empty status column as a hyphen so the table stays aligned and readable.
func dash(value string) string {
	if value == "" {
		return "-"
	}
	return value
}

// password sets or clears only an OS keyring entry, never a profile file or helper secret.
// Setting requires a hidden terminal prompt; clearing a missing entry is idempotent.
func (r *runner) password(c command) error {
	id := c.ids[0]
	if err := r.connect(); err != nil {
		return err
	}
	defer func() { _ = r.conn.Close() }()
	key, err := r.credentialKey(id)
	if err != nil {
		return err
	}
	if c.name == "password clear" {
		err := r.options.Secrets.Delete(key)
		if errors.Is(err, secrets.ErrNotFound) {
			return nil
		}
		return err
	}
	password, err := r.options.Prompt.Password(r.ctx, "Password for "+id+": ", false)
	if err != nil {
		if errors.Is(err, prompt.ErrUnavailable) {
			return fmt.Errorf("password set needs an interactive terminal: %w", err)
		}
		return err
	}
	return r.options.Secrets.Set(key, password)
}

// importProfiles prints secret-free drafts and optionally installs them over the socket.
// Conversion and validation finish before any mutation; helper rejection stops further writes.
func (r *runner) importProfiles(c command) error {
	drafts, warnings, err := importer.Import(r.ctx, c.plist, r.options.Converter)
	if err != nil {
		return err
	}
	for _, warning := range warnings {
		if _, err := fmt.Fprintln(r.errout, warning); err != nil {
			return err
		}
	}
	if err := writeJSON(r.out, drafts); err != nil {
		return err
	}
	if !c.apply || len(drafts) == 0 {
		return nil
	}
	if err := r.connect(); err != nil {
		return err
	}
	defer func() { _ = r.conn.Close() }()
	for _, draft := range drafts {
		data, err := json.Marshal(draft)
		if err != nil {
			return err
		}
		if err := r.call(protocol.Request{Op: "profile.put", ProfileJSON: data}, nil); err != nil {
			return err
		}
	}
	return nil
}

// preferences resolves secure user configuration only when credentials could be prompted.
// Malformed or insecure preferences are errors rather than silently enabling password storage.
func (r *runner) preferences() (userconfig.Config, error) {
	if r.options.Config != nil {
		return *r.options.Config, nil
	}
	p, err := paths.Resolve(r.options.Paths)
	if err != nil {
		return userconfig.Config{}, err
	}
	return userconfig.Load(r.ctx, p)
}

// answer uses the keyring only for password challenges; codes always require hidden input.
// Invalid replies allow up to three submissions for the same ID. Only an accepted password can be saved.
func (r *runner) answer(event protocol.Event, save bool) error {
	var secret, key string
	var err error
	prompted := true
	switch event.Kind {
	case "password":
		key, err = r.credentialKey(event.Profile)
		if err != nil {
			return err
		}
		secret, err = r.options.Secrets.Get(key)
		if err != nil && !errors.Is(err, secrets.ErrNotFound) && !errors.Is(err, secrets.ErrUnavailable) {
			return err
		}
		prompted = err != nil
	case "code":
	default:
		return errors.New("helper sent an unknown credential challenge")
	}
	for tries := 1; ; tries++ {
		if prompted {
			secret, err = r.options.Prompt.Password(r.ctx, challengeLabel(event), false)
			if err != nil {
				r.cancelAttempt(event)
				return err
			}
		}
		err = r.call(protocol.Request{Op: "answer", ChallengeID: event.ChallengeID, Secret: secret}, nil)
		if err == nil {
			break
		}
		var rejected *client.OperationError
		if !errors.As(err, &rejected) || rejected.Code != protocol.Invalid {
			return err
		}
		if tries == 3 {
			r.cancelAttempt(event)
			return err
		}
		prompted = true
	}
	if event.Kind == "password" {
		if r.credentials == nil {
			r.credentials = make(map[string]credential)
		}
		value := credential{attempt: event.Attempt, keyring: !prompted, key: key}
		if prompted && save {
			value.secret = secret
		}
		r.credentials[event.Profile] = value
	}
	return nil
}

// challengeLabel allows fixed native code prompts, never arbitrary helper text.
func challengeLabel(event protocol.Event) string {
	if event.Kind == "code" {
		switch event.Prompt {
		case "Enter your second-factor code", "Code rejected. Enter a new second-factor code":
			return event.Prompt + " for " + event.Profile + ": "
		}
	}
	return event.Kind + " for " + event.Profile + ": "
}

// cancelAttempt cancels only the owned challenge, even after invocation cancellation.
// A profile-wide down could stop a newer attempt if the challenge is already obsolete.
func (r *runner) cancelAttempt(event protocol.Event) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.ctx), 2*time.Second)
	defer cancel()
	if err := r.conn.Call(ctx, protocol.Request{Op: "cancel", ChallengeID: event.ChallengeID}, nil); err != nil {
		_, _ = fmt.Fprintf(r.errout, "%s: attempt left running; use fortix down %s (%v)\n", event.Profile, event.Profile, err)
	}
}

// finishCredential releases an attempt's retained password on its terminal state.
// Only a matching connected generation is saved; failed keyring authentication gets a recovery hint.
func (r *runner) finishCredential(event protocol.Event) error {
	value, ok := r.credentials[event.Profile]
	if !ok || value.attempt != event.Attempt {
		return nil
	}
	delete(r.credentials, event.Profile)
	if event.State == "connected" && value.secret != "" {
		if err := r.options.Secrets.Set(value.key, value.secret); err != nil {
			_, outputErr := fmt.Fprintf(r.errout, "password not saved: %s\n", err)
			return outputErr
		}
	}
	if event.State == "failed" && event.Code == backend.AuthenticationFailedCode && value.keyring {
		_, err := fmt.Fprintf(r.errout, "%s: saved password may be incorrect; run fortix password clear %s before retrying\n", event.Profile, event.Profile)
		return err
	}
	return nil
}

// certificateConfirmationRequired points callers to the explicit trust command.
func certificateConfirmationRequired(profile string) error {
	return fmt.Errorf("certificate requires confirmation; run fortix trust %s", profile)
}

// certificate prints the rejected certificate and sends only explicitly confirmed trust.
// Declining returns a failure and leaves the stored pin unchanged.
func (r *runner) certificate(event protocol.Event, trust, yes bool) error {
	if _, err := fmt.Fprintf(r.out, "%s: certificate rejected\nSHA256: %q\nSubject: %q\nIssuer: %q\n", event.Profile, event.Digest, event.Subject, event.Issuer); err != nil {
		return err
	}
	if !trust {
		return fmt.Errorf("%s: %w", event.Profile, certificateConfirmationRequired(event.Profile))
	}
	if !yes {
		confirmed, err := r.options.Prompt.Confirm(r.ctx, "Trust this certificate for "+event.Profile+"?")
		if err != nil {
			return err
		}
		if !confirmed {
			return errors.New("certificate trust declined")
		}
	}
	return r.call(protocol.Request{Op: "trust", Profile: event.Profile, Digest: event.Digest}, nil)
}

// upInactivity bounds the gap between events from attempts initiated by this caller.
const upInactivity = 5 * time.Minute

// errUpInactive distinguishes an idle wait from cancellation of the invocation.
var errUpInactive = errors.New("connection attempt inactive for five minutes")

// renewUpWait starts a fresh inactivity budget shared by event waits and prompts.
// The caller stops the previous budget before renewing it.
func (r *runner) renewUpWait(parent context.Context) context.CancelFunc {
	ctx, cancel := context.WithTimeoutCause(parent, upInactivity, errUpInactive)
	r.ctx = ctx
	return cancel
}

// upQueue records whether stopping was observed before or after the up request.
// A post-up stopping snapshot alone can also mean a fresh start is already stopping.
type upQueue uint8

// Queue states distinguish a possible reservation from one confirmed by ordered events.
const (
	notQueued upQueue = iota
	possiblyQueued
	confirmedQueue
)

// pendingUp tracks an observed generation or a reservation waiting for its successor.
// Only an initiated state or snapshot can establish ownership for private responses.
type pendingUp struct {
	attempt       uint64
	queue         upQueue
	owned         bool
	sawWantedStop bool
}

// terminalState reports whether a visible outcome completes a connection wait.
func terminalState(state string) bool {
	return state == "connected" || state == "failed" || state == "disconnected"
}

// queueStopped reports queue failures that do not require explicit certificate trust.
func queueStopped(state, detail string, wanted bool) bool {
	return terminalState(state) || state == "backoff" ||
		(state == "stopping" && (!wanted || detail == "network cleanup failed"))
}

// follow filters events by generation and verifies ambiguous queue cancellations.
// Initiated stopping events can confirm a reservation, but never own the old challenge.
func (r *runner) follow(p *pendingUp, e protocol.Event) (bool, error) {
	if e.Attempt != p.attempt {
		if p.queue == notQueued || e.Attempt < p.attempt || e.Type != "state" {
			return false, nil
		}
		if e.Attempt == p.attempt+1 && e.State == "starting" && e.Initiated {
			*p = pendingUp{attempt: e.Attempt, owned: true}
			return true, nil
		}
		if e.Attempt > p.attempt+1 || e.State == "starting" {
			return false, errors.New("queued start was superseded")
		}
		return false, nil
	}
	if e.Type != "state" {
		return p.owned, nil
	}
	if !p.owned && e.Initiated {
		if e.State == "starting" && p.queue != confirmedQueue {
			p.queue, p.owned = notQueued, true
		} else if e.State == "stopping" {
			p.queue = confirmedQueue
		}
	}
	if p.queue != notQueued {
		if e.State == "stopping" {
			if e.Wanted {
				p.sawWantedStop = true
			} else if !e.Initiated {
				return false, r.recheckQueuedStop(e)
			}
		}
		// The same attempt needs explicit trust even if only a snapshot showed it stopping.
		if e.State == "waiting_trust" {
			return false, certificateConfirmationRequired(e.Profile)
		}
		if (e.Initiated || p.sawWantedStop || e.State == "failed" || e.State == "disconnected") && queueStopped(e.State, e.Detail, e.Wanted) {
			return false, fmt.Errorf("queued start did not proceed (%s %q)", e.State, e.Detail)
		}
		return e.Initiated, nil
	}
	if !p.owned && !e.Initiated && e.State == "waiting_trust" {
		return false, certificateConfirmationRequired(e.Profile)
	}
	return true, nil
}

// recheckQueuedStop distinguishes a buffered Down from a lost queue using fresh status.
// The helper uses the predecessor's initiator, which need not be the reserving connection.
// A live queue or initiated successor leaves ownership to the ordered event stream.
func (r *runner) recheckQueuedStop(e protocol.Event) error {
	var entries []statusEntry
	if err := r.call(protocol.Request{Op: "status"}, &entries); err != nil {
		return err
	}
	state, detail := e.State, e.Detail
	for _, s := range entries {
		if s.Profile != e.Profile {
			continue
		}
		switch {
		case s.Attempt == e.Attempt+1 && s.Initiated:
			return nil
		case s.Attempt == e.Attempt && s.State == "stopping" && !queueStopped(s.State, s.Detail, s.Wanted):
			return nil
		case s.Attempt == e.Attempt && s.State == "waiting_trust":
			return certificateConfirmationRequired(s.Profile)
		}
		state, detail = s.State, s.Detail
		break
	}
	return fmt.Errorf("queued start did not proceed (%s %q)", state, detail)
}

// applySnapshot resolves ownership or a lost queue from the status after up.
// An initiated successor is authoritative even if neither snapshot saw the predecessor stopping.
func (p *pendingUp) applySnapshot(s statusEntry) error {
	switch {
	case s.Attempt > p.attempt:
		if !s.Initiated {
			return fmt.Errorf("queued start did not proceed (%s %q)", s.State, s.Detail)
		}
		*p = pendingUp{attempt: s.Attempt, owned: true}
	case s.Attempt == p.attempt && p.queue != notQueued && s.State == "waiting_trust":
		return certificateConfirmationRequired(s.Profile)
	case p.queue == confirmedQueue:
		if s.Attempt != p.attempt || queueStopped(s.State, s.Detail, s.Wanted) {
			return fmt.Errorf("queued start did not proceed (%s %q)", s.State, s.Detail)
		}
	case s.Attempt == p.attempt:
		switch s.State {
		case "stopping":
			if queueStopped(s.State, s.Detail, s.Wanted) {
				return fmt.Errorf("start stopped (%s %q)", s.State, s.Detail)
			}
			// The predecessor can be owned by another connection; the successor must be ours.
			p.queue = confirmedQueue
			if s.Initiated {
				p.queue = possiblyQueued
			}
		case "waiting_trust":
			if !p.owned && p.queue == notQueued && !s.Initiated {
				return certificateConfirmationRequired(s.Profile)
			}
			// Wait for the ordered starting event before accepting the certificate.
		default:
			p.owned = s.Initiated
		}
	}
	return nil
}

// up subscribes before starting selected attempts and waits for their terminal outcomes.
// Generations filter unrelated events; snapshots cover already-connected profiles and queued starts.
// Trust recaptures a rejected certificate because the protocol has no certificate snapshot operation.
func (r *runner) up(c command) error {
	cfg, err := r.preferences()
	if err != nil {
		return err
	}
	if err := r.call(protocol.Request{Op: "subscribe"}, nil); err != nil {
		return err
	}
	ids := c.ids
	if c.all {
		var list []profileState
		if err := r.call(protocol.Request{Op: "profile.list"}, &list); err != nil {
			return err
		}
		for _, entry := range list {
			ids = append(ids, entry.Profile)
		}
	}
	if len(ids) == 0 {
		_, err := fmt.Fprintln(r.errout, "no profiles")
		return err
	}
	var entries []statusEntry
	if err := r.call(protocol.Request{Op: "status"}, &entries); err != nil {
		return err
	}
	before := make(map[string]statusEntry, len(entries))
	for _, entry := range entries {
		before[entry.Profile] = entry
	}
	if c.name == "trust" {
		if entry, ok := before[ids[0]]; ok {
			switch entry.State {
			case "waiting_trust":
				if err := r.call(protocol.Request{Op: "down", Profile: ids[0]}, nil); err != nil {
					return err
				}
			case "disconnected", "failed":
			default:
				return errors.New("trust requires a disconnected, failed, or certificate-rejected profile")
			}
		}
	}
	pending := make(map[string]*pendingUp)
	var failures []error
	for _, id := range ids {
		entry := before[id]
		if c.name == "up" && entry.State == "waiting_trust" {
			failures = append(failures, fmt.Errorf("%s: %w", id, certificateConfirmationRequired(id)))
			continue
		}
		var result struct {
			Attempt uint64 `json:"attempt"`
		}
		if err := r.call(protocol.Request{Op: "up", Profile: id}, &result); err != nil {
			failures = append(failures, fmt.Errorf("%s: %w", id, err))
			continue
		}
		p := &pendingUp{attempt: result.Attempt}
		if entry.Attempt == result.Attempt && entry.State == "stopping" {
			p.queue = confirmedQueue
		}
		pending[id] = p
	}
	var snapshot []statusEntry
	if len(pending) != 0 {
		if err := r.call(protocol.Request{Op: "status"}, &snapshot); err != nil {
			return err
		}
	}
	last := make(map[string]stateDetail)
	for _, entry := range snapshot {
		p := pending[entry.Profile]
		if p == nil || entry.Attempt < p.attempt {
			continue
		}
		if err := p.applySnapshot(entry); err != nil {
			delete(pending, entry.Profile)
			failures = append(failures, fmt.Errorf("%s: %w", entry.Profile, err))
			continue
		}
		if entry.Attempt == p.attempt && terminalState(entry.State) {
			if err := r.transition(protocol.Event{Profile: entry.Profile, State: entry.State, Detail: entry.Detail}, last); err != nil {
				return err
			}
			delete(pending, entry.Profile)
			if entry.State != "connected" {
				failures = append(failures, fmt.Errorf("%s: %s", entry.Profile, entry.State))
			}
		}
	}
	parent := r.ctx
	cancel := r.renewUpWait(parent)
	defer func() { cancel(); r.ctx = parent }()
	for len(pending) != 0 && r.ctx.Err() == nil {
		select {
		case <-r.ctx.Done():
			continue
		case event, ok := <-r.conn.Events():
			if !ok {
				return errors.Join(append(failures, r.conn.Err())...)
			}
			p := pending[event.Profile]
			if p == nil || r.ctx.Err() != nil {
				continue
			}
			accepted, err := r.follow(p, event)
			if err != nil {
				failures = append(failures, fmt.Errorf("%s: %w", event.Profile, err))
				delete(pending, event.Profile)
				continue
			}
			if !accepted {
				continue
			}
			if p.owned || (p.queue != notQueued && event.Initiated) {
				cancel()
				cancel = r.renewUpWait(parent)
			}
			switch event.Type {
			case "challenge":
				if err := r.answer(event, c.save || cfg.RememberPasswords); err != nil {
					failures = append(failures, fmt.Errorf("%s: %w", event.Profile, err))
					delete(pending, event.Profile)
				}
			case "cert":
				err := r.certificate(event, c.name == "trust", c.yes)
				if err != nil {
					failures = append(failures, err)
					delete(pending, event.Profile)
				} else {
					*p = pendingUp{attempt: event.Attempt + 1}
				}
			case "state":
				if err := r.transition(event, last); err != nil {
					return err
				}
				if terminalState(event.State) {
					if err := r.finishCredential(event); err != nil {
						return err
					}
					delete(pending, event.Profile)
					if event.State != "connected" {
						failures = append(failures, fmt.Errorf("%s: %s", event.Profile, event.State))
					}
				}
			}
		}
	}
	if errors.Is(context.Cause(r.ctx), errUpInactive) {
		for _, id := range ids {
			if pending[id] != nil {
				_, _ = fmt.Fprintf(r.errout, "%s: attempt left running; use fortix down %s\n", id, id)
			}
		}
		failures = append(failures, errUpInactive)
	} else if len(pending) != 0 && r.ctx.Err() != nil {
		failures = append(failures, r.ctx.Err())
	}
	return errors.Join(failures...)
}

// stateDetail identifies a visible status update even if its phase has not changed.
type stateDetail struct{ state, detail string }

// transition suppresses duplicate status updates and quotes helper detail for terminal safety.
func (r *runner) transition(event protocol.Event, last map[string]stateDetail) error {
	next := stateDetail{event.State, event.Detail}
	if last[event.Profile] == next {
		return nil
	}
	last[event.Profile] = next
	if event.Detail == "" {
		_, err := fmt.Fprintf(r.out, "%s: %s\n", event.Profile, event.State)
		return err
	}
	_, err := fmt.Fprintf(r.out, "%s: %s (%q)\n", event.Profile, event.State, event.Detail)
	return err
}

// credentialKey reads the helper-owned profile identity before accessing a password.
// Active profiles cannot be edited; retained credentials keep this exact key until saved.
func (r *runner) credentialKey(id string) (string, error) {
	var p profile.Profile
	if err := r.call(protocol.Request{Op: "profile.get", Profile: id}, &p); err != nil {
		return "", err
	}
	if p.ID != id {
		return "", errors.New("helper returned incorrect credential profile")
	}
	return secrets.Key(&p), nil
}
