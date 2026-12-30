package telegram

import (
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/Tuhis/Nyyrikki/internal/approval"
	"github.com/Tuhis/Nyyrikki/internal/codes"
)

// Limits from docs/05 D8 and D9 and the Bot API (docs/05 M3).
const (
	maxReasonRunes     = 500
	maxClientNameRunes = 64
	maxMessageLen      = 4096
	cutMarker          = "…(cut)"
	claimHeader        = "Agent's claim (unverified):"
)

// errTooLarge is the agent-facing message of docs/05 D9.
const errTooLargeMsg = "request too large to show the approver; split it"

// statusReserve is room kept for the status line a settled prompt gains
// (docs/05 D6, D7), so that every later edit of a prompt that was sent
// also fits. The longest line is shorter than this.
const statusReserve = 64

// sanitize shows characters that could hide or reorder text as \u{…}:
// controls, bidi controls, zero-width and other format characters, line and
// paragraph separators, private-use and surrogate code points, Hangul
// fillers, every default-ignorable code point, the Braille blank, invalid
// UTF-8, and combining marks past the fourth in a row (docs/05 D8, review
// L3). keepNewlines keeps '\n' and '\t'
// as they are, for multi-line blocks (stdin, reason); they can't leave the
// block they are in.
func sanitize(s string, keepNewlines bool) string {
	var sb strings.Builder
	sb.Grow(len(s))
	marks := 0 // consecutive combining marks (Mn, Me) so far
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		i += size
		if r == utf8.RuneError && size <= 1 {
			sb.WriteString(`\u{fffd}`)
			marks = 0
			continue
		}
		if keepNewlines && (r == '\n' || r == '\t') {
			sb.WriteRune(r)
			marks = 0
			continue
		}
		// Review L3: a long run of combining marks stacks into an
		// unreadable smear that can cover the text around it. The first
		// maxMarks of a run are kept; the rest of the run is shown.
		if unicode.In(r, unicode.Mn, unicode.Me) {
			marks++
		} else {
			marks = 0
		}
		if hidden(r) || marks > maxMarks {
			fmt.Fprintf(&sb, `\u{%04x}`, r)
			continue
		}
		sb.WriteRune(r)
	}
	return sb.String()
}

func hidden(r rune) bool {
	switch {
	case unicode.IsControl(r): // Cc: C0, DEL, C1
		return true
	case r >= 0x202A && r <= 0x202E, r >= 0x2066 && r <= 0x2069, r == 0x200E, r == 0x200F, r == 0x061C: // bidi
		return true
	case r >= 0x200B && r <= 0x200D, r == 0x2060, r == 0xFEFF: // zero-width
		return true
	case r == 0x115F, r == 0x1160, r == 0x3164, r == 0xFFA0: // Hangul fillers render blank
		return true
	case unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp, unicode.Co, unicode.Cs):
		return true
	// Review L3: every default-ignorable code point renders as nothing.
	// Other_Default_Ignorable_Code_Point covers U+034F, U+115F/1160,
	// U+17B4/17B5, U+3164, U+FFA0 and the reserved ranges; the variation
	// selectors and Mongolian FVS are listed explicitly, since Go keeps them
	// in Variation_Selector instead.
	case unicode.Is(unicode.Other_Default_Ignorable_Code_Point, r),
		unicode.Is(unicode.Variation_Selector, r),
		r == 0x034F, r >= 0xFE00 && r <= 0xFE0F, r >= 0xE0100 && r <= 0xE01EF,
		r >= 0x180B && r <= 0x180F, r == 0x17B4, r == 0x17B5:
		return true
	case r == 0x2800: // Braille pattern blank: a visible-width blank
		return true
	// Every space but U+0020 (docs/07 D2): a shell splits words only on
	// ASCII blanks, so "notes<NBSP>#" is one word, not a comment.
	case unicode.Is(unicode.Zs, r) && r != ' ':
		return true
	}
	return false
}

// maxMarks is the longest run of combining marks shown as is (review L3).
const maxMarks = 4

// escapeHTML escapes the three characters HTML parse mode requires
// (docs/05 M3).
func escapeHTML(s string) string {
	return htmlEscaper.Replace(s)
}

var htmlEscaper = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;")

// cut shortens s to n runes and marks the cut (docs/05 D8).
func cut(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	r := []rune(s)
	return string(r[:n]) + cutMarker
}

// show is the one way text reaches a message: sanitized, then escaped.
func show(s string, keepNewlines bool) string {
	return escapeHTML(sanitize(s, keepNewlines))
}

func code(s string) string { return "<code>" + show(s, false) + "</code>" }

func clock(t time.Time) string { return t.UTC().Format("15:04:05") }

func renderRunAs(sb *strings.Builder, id approval.Identity) {
	sb.WriteString("<b>Runs as:</b> ")
	sb.WriteString(code(id.User))
	if len(id.Groups) > 0 {
		sb.WriteString(", groups ")
		for i, g := range id.Groups {
			if i > 0 {
				sb.WriteString(", ")
			}
			sb.WriteString(code(g))
		}
	}
	sb.WriteString("\n")
}

func renderAgent(sb *strings.Builder, a approval.Agent) {
	sb.WriteString("<b>Agent:</b> ")
	sb.WriteString(code(cut(a.ClientName, maxClientNameRunes)))
	sb.WriteString(" <i>(name claimed by the client)</i>\n")
	sb.WriteString("key ")
	sb.WriteString(code(a.KeyShort))
	sb.WriteString(", signed in ")
	if a.SignedInAt.IsZero() {
		sb.WriteString("at an unknown time")
	} else {
		sb.WriteString(a.SignedInAt.UTC().Format("2006-01-02 15:04:05") + " UTC")
	}
	sb.WriteString("\n")
}

// renderReason puts the reason in its own blockquote under the claim header.
// It is the only place agent prose appears (docs/05 D5, D8).
func renderReason(sb *strings.Builder, reason string) {
	sb.WriteString("<b>" + claimHeader + "</b>\n<blockquote>")
	if strings.TrimSpace(reason) == "" {
		sb.WriteString("<i>(no reason given)</i>")
	} else {
		sb.WriteString(show(cut(reason, maxReasonRunes), true))
	}
	sb.WriteString("</blockquote>\n")
}

// Fixed texts of docs/07 D12, one definition each.
const (
	rootViaSudo    = "root via sudo"
	interactiveSSH = "what is typed is not shown"
	loginShell     = "none, a login shell"
	stdinNotShown  = "stdin is not shown. If the command runs it, you can't see what runs"
	noSessionKill  = "This host doesn't finish cuts: what this starts may keep running after the approval ends, and anything does if the host is unreachable"
	// The host check of an elevation's SSH target failed (docs/08 D10).
	hostUnreachable = "not reachable now: treated as not finishing cuts"
	hostCheckFailed = "host check failed: treated as not finishing cuts"
)

// checkDetail matches the detail of a failed host check that may be
// shown: Nyyrikki's own codes only. Anything else is left out.
var checkDetail = regexp.MustCompile(`^[a-z_]{1,40}$`)

// renderSSHRunAs is "Runs as" for an SSH target: the account on the
// host's address, and whether that is root (docs/07 D12).
func renderSSHRunAs(sb *strings.Builder, h approval.SSHHost) {
	sb.WriteString("<b>Runs as:</b> ")
	sb.WriteString(code(h.Account))
	sb.WriteString(" on ")
	sb.WriteString(code(h.Address))
	sb.WriteString("\n")
	if h.Sudo {
		sb.WriteString("<b>" + rootViaSudo + "</b>\n")
	}
}

// renderRun renders the one-off prompt of docs/05 D5 (docs/07 D12 for an
// SSH target), without a status line.
func renderRun(p approval.RunPrompt) string {
	if p.SSH != nil {
		return renderSSHRun(p)
	}
	if p.SOPS != nil {
		return renderSOPSRun(p)
	}
	if p.AWS != nil {
		return renderAWSRun(p)
	}
	var sb strings.Builder
	sb.WriteString("<b>Run request</b> on ")
	sb.WriteString(code(p.Target))
	sb.WriteString("\n")
	renderRunAs(&sb, p.RunAs)
	renderAgent(&sb, p.Agent)
	sb.WriteString("\n<b>Request:</b>\n<pre>")
	sb.WriteString(show(p.Argv, false))
	sb.WriteString("</pre>\n")
	if p.Stdin != "" {
		sb.WriteString("<b>stdin:</b>\n<pre>")
		sb.WriteString(show(p.Stdin, true))
		sb.WriteString("</pre>\n")
	}
	if p.Interactive {
		sb.WriteString("<b>Interactive:</b> yes (terminal session)\n")
	}
	sb.WriteString("\n")
	renderReason(&sb, p.Reason)
	sb.WriteString("\n<b>Answer by:</b> " + clock(p.ExpiresAt) + " UTC")
	return sb.String()
}

// renderSSHRun renders a one-off prompt for an SSH target (docs/07 D12,
// §5.3). The command is shown in full, newlines included: it is what the
// host's shell reads. stdin is never shown, only its size and hash
// (docs/07 OD6).
func renderSSHRun(p approval.RunPrompt) string {
	var sb strings.Builder
	sb.WriteString("<b>Run request</b> on ")
	sb.WriteString(code(p.Target))
	sb.WriteString("\n")
	renderSSHRunAs(&sb, *p.SSH)
	renderAgent(&sb, p.Agent)
	if p.Argv == "" {
		// A login shell (sshtarget.Build allows no command only for an
		// interactive run). Outside <pre>, so no command reads like it.
		sb.WriteString("\n<b>Command:</b> <i>" + loginShell + "</i>\n")
	} else {
		sb.WriteString("\n<b>Command:</b>\n<pre>")
		sb.WriteString(show(p.Argv, true))
		sb.WriteString("</pre>\n")
	}
	if p.Stdin != "" {
		sb.WriteString("<b>stdin:</b> ")
		sb.WriteString(code(p.Stdin))
		sb.WriteString("\n<b>" + stdinNotShown + "</b>\n")
	}
	if p.Interactive {
		sb.WriteString("<b>Interactive:</b> " + interactiveSSH + "\n")
	}
	if !p.SSH.SessionKill {
		sb.WriteString("<b>" + noSessionKill + "</b>\n")
	}
	sb.WriteString("\n")
	renderReason(&sb, p.Reason)
	sb.WriteString("\n<b>Answer by:</b> " + clock(p.ExpiresAt) + " UTC")
	return sb.String()
}

// Fixed texts of docs/10 D8, one definition each.
const (
	sopsFileClaim  = "File (agent's claim):"
	sopsFileSays   = "The file says:"
	sopsElevation  = "decrypts and changes any file encrypted with:"
	sopsKeyHeading = "KMS key:"
)

// renderSOPSRun renders a one-off prompt for a SOPS target (docs/10 D8,
// §5.3). It leads with what is asked, in Nyyrikki's own wording, then
// says which file: its name, which is the agent's claim and is marked
// so, and the file's own cleartext values, each on a line of its own
// inside <pre>, where no value can start another line of the message.
// The file itself is never shown, only its size and hash, and an
// encrypt shows no value at all.
func renderSOPSRun(p approval.RunPrompt) string {
	s := p.SOPS
	var sb strings.Builder
	sb.WriteString("<b>Run request</b> on ")
	sb.WriteString(code(p.Target))
	sb.WriteString("\n<b>")
	sb.WriteString(show(s.Asks, false))
	sb.WriteString("</b>\n<b>" + escapeHTML(sopsFileClaim) + "</b> ")
	sb.WriteString(code(s.FileName))
	sb.WriteString("\n")
	if s.ShowSays {
		sb.WriteString("<b>" + sopsFileSays + "</b>")
		if len(s.Says) > 0 {
			sb.WriteString("\n<pre>")
			for i, line := range s.Says {
				if i > 0 {
					sb.WriteString("\n")
				}
				sb.WriteString(show(line, false))
			}
			sb.WriteString("</pre>\n")
		} else {
			sb.WriteString(" <i>" + show(s.SaysNote, false) + "</i>\n")
		}
	}
	renderRunAs(&sb, p.RunAs)
	for _, k := range s.KMSKeys {
		sb.WriteString("<b>" + sopsKeyHeading + "</b> " + code(k) + "\n")
	}
	renderAgent(&sb, p.Agent)
	sb.WriteString("\n<b>Request:</b>\n<pre>")
	sb.WriteString(show(p.Argv, false))
	sb.WriteString("</pre>\n<b>File:</b> ")
	sb.WriteString(code(p.Stdin))
	sb.WriteString("\n\n")
	renderReason(&sb, p.Reason)
	sb.WriteString("\n<b>Answer by:</b> " + clock(p.ExpiresAt) + " UTC")
	return sb.String()
}

// awsElevation is the fixed text of docs/11 §5.3: how wide a window on an
// AWS target is.
const awsElevation = "any allowed AWS command, in any service"

// renderAWSRun renders a one-off prompt for an AWS target (docs/11 D8,
// §5.3): the operation, account, region and role in Nyyrikki's own words,
// then the command as sent, with secret values already replaced.
func renderAWSRun(p approval.RunPrompt) string {
	a := p.AWS
	var sb strings.Builder
	sb.WriteString("<b>Run request</b> on " + code(p.Target) + "\n")
	sb.WriteString("<b>AWS:</b> " + code(a.Command) + "\n")
	sb.WriteString("<b>Account:</b> " + code(a.Account) + " <b>Region:</b> " + code(a.Region) + "\n")
	sb.WriteString("<b>Runs as:</b> role " + code(a.Role) + ", for " + code(a.Human) + "\n")
	renderAgent(&sb, p.Agent)
	sb.WriteString("\n<b>Request:</b>\n<pre>" + show(p.Argv, false) + "</pre>\n")
	if p.Stdin != "" {
		sb.WriteString("<b>stdin:</b>\n<pre>" + show(p.Stdin, true) + "</pre>\n")
	}
	sb.WriteString("\n")
	renderReason(&sb, p.Reason)
	sb.WriteString("\n<b>Answer by:</b> " + clock(p.ExpiresAt) + " UTC")
	return sb.String()
}

// renderElevation renders the elevation prompt of docs/05 D7. Each SSH
// target gets its own line, saying whether the window is one of root
// there (docs/07 D12). Every target is listed, and each group the agent
// named gets a line with its members (docs/08 D11): the approver sees
// what the elevation covers, not just a group's name.
func renderElevation(p approval.ElevationPrompt) string {
	var sb strings.Builder
	sb.WriteString("<b>Elevation request</b>\n<b>Targets:</b> ")
	codeList(&sb, p.Targets)
	sb.WriteString("\n")
	for _, g := range p.Groups {
		sb.WriteString("<b>Group</b> " + code(g.Name) + " = ")
		codeList(&sb, g.Targets)
		sb.WriteString("\n")
	}
	sb.WriteString("<b>Duration:</b> " + duration(p.Duration) + "\n")
	if len(p.SSH)+len(p.SOPS)+len(p.AWS) < len(p.Targets) {
		renderRunAs(&sb, p.RunAs)
	}
	// docs/10 D8: a window on a SOPS target is a window on every file
	// its keys protect.
	for _, st := range p.SOPS {
		sb.WriteString("<b>On</b> " + code(st.Target) + ": <b>" + sopsElevation + "</b> ")
		codeList(&sb, st.Keys)
		sb.WriteString("\n")
	}
	for _, at := range p.AWS {
		sb.WriteString("<b>On</b> " + code(at.Target) + ": <b>" + awsElevation + "</b>, as role " +
			code(at.Role) + " in account " + code(at.Account) + "\n")
	}
	for _, h := range p.SSH {
		sb.WriteString("<b>On</b> " + code(h.Target) + ": " + code(h.Account) + " on " + code(h.Address))
		if h.Sudo {
			sb.WriteString(", <b>" + rootViaSudo + "</b>")
		}
		sb.WriteString("\n")
		switch {
		case h.CheckFailed == codes.DetailHostUnreachable:
			sb.WriteString("<b>" + hostUnreachable + "</b>\n")
		case h.CheckFailed != "":
			sb.WriteString("<b>" + hostCheckFailed + "</b>")
			if checkDetail.MatchString(h.CheckFailed) {
				sb.WriteString(" (" + code(h.CheckFailed) + ")")
			}
			sb.WriteString("\n")
		}
		if !h.SessionKill || h.CheckFailed != "" {
			sb.WriteString("<b>" + noSessionKill + "</b>\n")
		}
	}
	renderAgent(&sb, p.Agent)
	sb.WriteString("\n")
	renderReason(&sb, p.Reason)
	sb.WriteString("\n<b>Answer by:</b> " + clock(p.ExpiresAt) + " UTC")
	return sb.String()
}

// Fixed texts of the enrollment prompt (docs/08 §5.2).
const (
	enrollCompare     = "Compare it with what the setup printed on the host. Approve only if they are the same."
	enrollNoSudo      = "no root (no sudo)"
	enrollKills       = "finishes cuts (as the host reports)"
	enrollDoesntKill  = "doesn't finish cuts (as the host reports)"
	enrollWhatItMeans = "Approving makes Nyyrikki trust this host key for this target's address."
)

// renderEnroll renders the enrollment prompt of docs/08 §5.2. Every value
// is shown escaped and in <code>: the target and address come from
// config, the fingerprint is Nyyrikki's own computation over the key the
// host sent, and session_kill is a boolean the host reported, labelled
// as its report.
func renderEnroll(p approval.EnrollPrompt) string {
	var sb strings.Builder
	sb.WriteString("<b>Enroll SSH host:</b> " + code(p.Target) + "\n")
	sb.WriteString("<b>Address:</b> " + code(p.Address) + "\n")
	sb.WriteString("<b>Host key (as the host sent it):</b> " + code(p.HostKey) + "\n")
	sb.WriteString("<b>" + enrollCompare + "</b>\n")
	if p.Sudo {
		sb.WriteString("<b>" + rootViaSudo + "</b>")
	} else {
		sb.WriteString(enrollNoSudo)
	}
	sb.WriteString(" · ")
	if p.SessionKill {
		sb.WriteString(enrollKills)
	} else {
		sb.WriteString("<b>" + enrollDoesntKill + "</b>")
	}
	sb.WriteString("\n")
	sb.WriteString("Asked from " + code(p.ClientAddr) + ", token issued ")
	if p.TokenIssued.IsZero() {
		sb.WriteString("at an unknown time")
	} else {
		sb.WriteString(clock(p.TokenIssued) + " UTC")
	}
	sb.WriteString("\n" + enrollWhatItMeans + "\n")
	sb.WriteString("\n<b>Answer by:</b> " + clock(p.ExpiresAt) + " UTC")
	return sb.String()
}

// codeList writes xs as a comma-separated list of <code> items.
func codeList(sb *strings.Builder, xs []string) {
	for i, x := range xs {
		if i > 0 {
			sb.WriteString(", ")
		}
		sb.WriteString(code(x))
	}
}

func duration(d time.Duration) string {
	d = d.Round(time.Second)
	if d > 0 && d%time.Minute == 0 {
		return fmt.Sprintf("%d min", int(d/time.Minute))
	}
	return d.String()
}

// statusLine is the line a settled prompt gains (docs/05 D6, D7). An
// unknown kind is an error: the prompt keeps its buttons rather than
// claiming an outcome nobody decided.
func statusLine(o approval.Outcome, now time.Time) (string, error) {
	at := o.At
	if at.IsZero() {
		at = now
	}
	var s string
	switch o.Kind {
	case approval.Approved:
		s = "Approved at " + clock(at) + " UTC"
	case approval.Denied:
		s = "Denied at " + clock(at) + " UTC"
	case approval.Expired:
		s = "Expired: denied"
	case approval.Withdrawn:
		s = "Withdrawn by the agent"
	case approval.Failed:
		s = "Failed: not completed"
	case approval.ElevationLive:
		if o.Until.IsZero() {
			return "", fmt.Errorf("telegram: ElevationLive without Until")
		}
		s = "Live until " + clock(o.Until) + " UTC"
	case approval.ElevationEnded:
		s = "Ended at " + clock(at) + " UTC"
	case approval.ElevationExpired:
		s = "Expired at " + clock(at) + " UTC"
	case approval.SessionApproved:
		s = "Approved at " + clock(at) + " UTC"
	case approval.SessionLive:
		s = "Session live since " + clock(at) + " UTC"
	case approval.SessionEnded:
		s = "Session ended at " + clock(at) + " UTC"
	case approval.SessionUnused:
		s = "Approved; the session was never started"
	default:
		return "", fmt.Errorf("telegram: unknown outcome kind %d", o.Kind)
	}
	if o.By != "" {
		s += " by " + show(cut(o.By, maxClientNameRunes), false)
	}
	return "<b>" + s + "</b>", nil
}

func withStatus(body, status string) string { return body + "\n\n" + status }

// textLen is the length Telegram checks against 4096: characters after
// entity parsing, counted in UTF-16 code units. Tags don't count and an
// entity counts as one. Every '<' and '&' in a rendered message is
// Nyyrikki's own markup, since agent text is escaped.
func textLen(html string) int {
	n := 0
	for i := 0; i < len(html); {
		switch html[i] {
		case '<':
			j := strings.IndexByte(html[i:], '>')
			if j < 0 {
				return n + len(html) - i
			}
			i += j + 1
			continue
		case '&':
			j := strings.IndexByte(html[i:], ';')
			if j < 0 {
				return n + len(html) - i
			}
			n++
			i += j + 1
			continue
		}
		r, size := utf8.DecodeRuneInString(html[i:])
		if l := utf16.RuneLen(r); l > 0 {
			n += l
		} else {
			n += 2 // invalid: count high
		}
		i += size
	}
	return n
}

// fits reports whether body, plus any status line it may later carry, is
// within Telegram's limit (docs/05 D9).
func fits(body string) bool {
	return textLen(body)+2+statusReserve <= maxMessageLen
}
