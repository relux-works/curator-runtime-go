package runtimeusage

import (
	"fmt"
	"io"
	"strings"
	"unicode"
)

const (
	colProvider  = 16
	colHarness   = 14
	colStatus    = 15
	colWindow    = 24
	colRemaining = 9
	colUsed      = 8
	colResetsAt  = 20
	colNote      = 40
)

// DisplayCellWidth computes deterministic terminal display-cell width
// (ASCII printable = 1, East Asian Wide / Fullwidth = 2, stripped marks = 0).
func DisplayCellWidth(s string) int {
	w := 0
	for _, r := range s {
		w += runeDisplayWidth(r)
	}
	return w
}

func runeDisplayWidth(r rune) int {
	if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || unicode.Is(unicode.M, r) || r == '\u2028' || r == '\u2029' {
		return 0
	}
	if isEastAsianWide(r) {
		return 2
	}
	return 1
}

// eastAsianWideTable is the pinned Unicode 15.1 EastAsianWidth.txt table of
// East Asian Wide (W) and Fullwidth (F) code points (stdlib unicode.RangeTable,
// zero external dependencies, deterministic O(log N) binary search).
var eastAsianWideTable = &unicode.RangeTable{
	R16: []unicode.Range16{
		{0x1100, 0x115F, 1},
		{0x231A, 0x231B, 1},
		{0x2329, 0x232A, 1},
		{0x23E9, 0x23EC, 1},
		{0x23F0, 0x23F0, 1},
		{0x23F3, 0x23F3, 1},
		{0x25FD, 0x25FE, 1},
		{0x2614, 0x2615, 1},
		{0x2648, 0x2653, 1},
		{0x267F, 0x267F, 1},
		{0x2693, 0x2693, 1},
		{0x26A1, 0x26A1, 1},
		{0x26AA, 0x26AB, 1},
		{0x26BD, 0x26BE, 1},
		{0x26C4, 0x26C5, 1},
		{0x26CE, 0x26CE, 1},
		{0x26D4, 0x26D4, 1},
		{0x26EA, 0x26EA, 1},
		{0x26F2, 0x26F3, 1},
		{0x26F5, 0x26F5, 1},
		{0x26FA, 0x26FA, 1},
		{0x26FD, 0x26FD, 1},
		{0x2705, 0x2705, 1},
		{0x270A, 0x270B, 1},
		{0x2728, 0x2728, 1},
		{0x274C, 0x274C, 1},
		{0x274E, 0x274E, 1},
		{0x2753, 0x2755, 1},
		{0x2757, 0x2757, 1},
		{0x2795, 0x2797, 1},
		{0x27B0, 0x27B0, 1},
		{0x27BF, 0x27BF, 1},
		{0x2B1B, 0x2B1C, 1},
		{0x2B50, 0x2B50, 1},
		{0x2B55, 0x2B55, 1},
		{0x2E80, 0x2E99, 1},
		{0x2E9B, 0x2EF3, 1},
		{0x2F00, 0x2FD5, 1},
		{0x2FF0, 0x303E, 1},
		{0x3041, 0x3096, 1},
		{0x3099, 0x30FF, 1},
		{0x3105, 0x312F, 1},
		{0x3131, 0x318E, 1},
		{0x3190, 0x31E3, 1},
		{0x31EF, 0x321E, 1},
		{0x3220, 0x3247, 1},
		{0x3250, 0x4DBF, 1},
		{0x4E00, 0xA48C, 1},
		{0xA490, 0xA4C6, 1},
		{0xA960, 0xA97C, 1},
		{0xAC00, 0xD7A3, 1},
		{0xF900, 0xFAFF, 1},
		{0xFE10, 0xFE19, 1},
		{0xFE30, 0xFE52, 1},
		{0xFE54, 0xFE66, 1},
		{0xFE68, 0xFE6B, 1},
		{0xFF01, 0xFF60, 1},
		{0xFFE0, 0xFFE6, 1},
	},
	R32: []unicode.Range32{
		{0x16FE0, 0x16FE4, 1},
		{0x16FF0, 0x16FF1, 1},
		{0x17000, 0x187F7, 1},
		{0x18800, 0x18CD5, 1},
		{0x18D00, 0x18D08, 1},
		{0x1AFF0, 0x1AFF3, 1},
		{0x1AFF5, 0x1AFFB, 1},
		{0x1AFFD, 0x1AFFE, 1},
		{0x1B000, 0x1B122, 1},
		{0x1B132, 0x1B132, 1},
		{0x1B150, 0x1B152, 1},
		{0x1B155, 0x1B155, 1},
		{0x1B164, 0x1B167, 1},
		{0x1B170, 0x1B2FB, 1},
		{0x1F004, 0x1F004, 1},
		{0x1F0CF, 0x1F0CF, 1},
		{0x1F18E, 0x1F18E, 1},
		{0x1F191, 0x1F19A, 1},
		{0x1F200, 0x1F202, 1},
		{0x1F210, 0x1F23B, 1},
		{0x1F240, 0x1F248, 1},
		{0x1F250, 0x1F251, 1},
		{0x1F260, 0x1F265, 1},
		{0x1F300, 0x1F320, 1},
		{0x1F32D, 0x1F335, 1},
		{0x1F337, 0x1F37C, 1},
		{0x1F37E, 0x1F393, 1},
		{0x1F3A0, 0x1F3CA, 1},
		{0x1F3CF, 0x1F3D3, 1},
		{0x1F3E0, 0x1F3F0, 1},
		{0x1F3F4, 0x1F3F4, 1},
		{0x1F3F8, 0x1F43E, 1},
		{0x1F440, 0x1F440, 1},
		{0x1F442, 0x1F4FC, 1},
		{0x1F4FF, 0x1F53D, 1},
		{0x1F54B, 0x1F54E, 1},
		{0x1F550, 0x1F567, 1},
		{0x1F57A, 0x1F57A, 1},
		{0x1F595, 0x1F596, 1},
		{0x1F5A4, 0x1F5A4, 1},
		{0x1F5FB, 0x1F64F, 1},
		{0x1F680, 0x1F6C5, 1},
		{0x1F6CC, 0x1F6CC, 1},
		{0x1F6D0, 0x1F6D2, 1},
		{0x1F6D5, 0x1F6D7, 1},
		{0x1F6DC, 0x1F6DF, 1},
		{0x1F6EB, 0x1F6EC, 1},
		{0x1F6F4, 0x1F6FC, 1},
		{0x1F7E0, 0x1F7EB, 1},
		{0x1F7F0, 0x1F7F0, 1},
		{0x1F90C, 0x1F93A, 1},
		{0x1F93C, 0x1F945, 1},
		{0x1F947, 0x1F9FF, 1},
		{0x1FA70, 0x1FA7C, 1},
		{0x1FA80, 0x1FA88, 1},
		{0x1FA90, 0x1FABD, 1},
		{0x1FABF, 0x1FAC5, 1},
		{0x1FACE, 0x1FADB, 1},
		{0x1FAE0, 0x1FAE8, 1},
		{0x1FAF0, 0x1FAF8, 1},
		{0x20000, 0x2FFFD, 1},
		{0x30000, 0x3FFFD, 1},
	},
}

func isEastAsianWide(r rune) bool {
	return unicode.Is(eastAsianWideTable, r)
}

// SanitizeTableCell strips all C0/C1/DEL control chars, Unicode Cf formatters,
// line/paragraph separators, and all Unicode combining marks (Mn, Me, Mc),
// collapses whitespace, and truncates strictly by DisplayCellWidth (SPEC-006 CR-USAGE-008).
func SanitizeTableCell(s string, maxWidth int) string {
	var cleaned strings.Builder
	cleaned.Grow(len(s))
	lastSpace := false
	for _, r := range s {
		if r == '\r' || r == '\n' || r == '\t' {
			if !lastSpace && cleaned.Len() > 0 {
				cleaned.WriteByte(' ')
				lastSpace = true
			}
			continue
		}
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || unicode.Is(unicode.M, r) || r == '\u2028' || r == '\u2029' {
			continue
		}
		if r == ' ' {
			if !lastSpace && cleaned.Len() > 0 {
				cleaned.WriteByte(' ')
				lastSpace = true
			}
			continue
		}
		cleaned.WriteRune(r)
		lastSpace = false
	}
	text := strings.TrimSpace(cleaned.String())
	if maxWidth <= 0 || DisplayCellWidth(text) <= maxWidth {
		return text
	}
	if maxWidth <= 3 {
		return truncateToCellWidth(text, maxWidth)
	}
	return truncateToCellWidth(text, maxWidth-3) + "..."
}

func truncateToCellWidth(s string, maxWidth int) string {
	var b strings.Builder
	w := 0
	for _, r := range s {
		rw := runeDisplayWidth(r)
		if w+rw > maxWidth {
			break
		}
		b.WriteRune(r)
		w += rw
	}
	return b.String()
}

func padCell(s string, width int) string {
	cw := DisplayCellWidth(s)
	if cw >= width {
		return s
	}
	return s + strings.Repeat(" ", width-cw)
}

func auditRenderedCell(cell string, maxWidth int, secretVariants []string) string {
	if cell == "" {
		return ""
	}
	if MatchesForwardedSecret(cell, secretVariants) || containsSecretNoPathCheck(cell) {
		return SanitizeTableCell("[redacted]", maxWidth)
	}
	return cell
}

// FormatTable renders a deterministic, terminal-safe, display-cell-aligned
// plain-text table for `curator-runtime usage` when --json is omitted,
// re-auditing every final rendered cell after all transformations (SPEC-006 CR-USAGE-007 & CR-USAGE-008).
func FormatTable(w io.Writer, rep UsageReport, secretVariants []string) error {
	header := fmt.Sprintf("%s  %s  %s  %s  %s  %s  %s  %s\n",
		padCell("PROVIDER", colProvider),
		padCell("HARNESS", colHarness),
		padCell("STATUS", colStatus),
		padCell("WINDOW", colWindow),
		padCell("REMAINING", colRemaining),
		padCell("USED", colUsed),
		padCell("RESETS AT", colResetsAt),
		"NOTE",
	)
	if _, err := io.WriteString(w, header); err != nil {
		return err
	}
	if len(rep.Providers) == 0 {
		_, err := io.WriteString(w, "(no matching providers)\n")
		return err
	}
	writeRow := func(prov, harness, status, window, rem, used, reset, note string) error {
		prov = auditRenderedCell(SanitizeTableCell(prov, colProvider), colProvider, secretVariants)
		harness = auditRenderedCell(SanitizeTableCell(harness, colHarness), colHarness, secretVariants)
		status = auditRenderedCell(SanitizeTableCell(status, colStatus), colStatus, secretVariants)
		window = auditRenderedCell(SanitizeTableCell(window, colWindow), colWindow, secretVariants)
		rem = auditRenderedCell(SanitizeTableCell(rem, colRemaining), colRemaining, secretVariants)
		used = auditRenderedCell(SanitizeTableCell(used, colUsed), colUsed, secretVariants)
		reset = auditRenderedCell(SanitizeTableCell(reset, colResetsAt), colResetsAt, secretVariants)
		note = auditRenderedCell(SanitizeTableCell(note, colNote), colNote, secretVariants)

		line := fmt.Sprintf("%s  %s  %s  %s  %s  %s  %s  %s\n",
			padCell(prov, colProvider),
			padCell(harness, colHarness),
			padCell(status, colStatus),
			padCell(window, colWindow),
			padCell(rem, colRemaining),
			padCell(used, colUsed),
			padCell(reset, colResetsAt),
			note,
		)
		_, err := io.WriteString(w, line)
		return err
	}

	for _, p := range rep.Providers {
		harnessCol := p.Harness
		if harnessCol == "" {
			harnessCol = "-"
		}
		if p.Status != StatusOK {
			note := p.ErrorCode
			if p.Hint != "" {
				note = p.ErrorCode + ": " + p.Hint
			}
			if err := writeRow(p.ID, harnessCol, p.Status, "-", "-", "-", "-", note); err != nil {
				return err
			}
			continue
		}
		if len(p.Windows) == 0 {
			note := p.Source
			if p.Summary != "" {
				if note != "" {
					note += " | " + p.Summary
				} else {
					note = p.Summary
				}
			}
			if p.Stale {
				note = strings.TrimSpace(note + " [stale]")
			}
			if note == "" {
				note = "-"
			}
			if err := writeRow(p.ID, harnessCol, p.Status, "-", "-", "-", "-", note); err != nil {
				return err
			}
			continue
		}
		for wi, win := range p.Windows {
			winName := win.Label
			if winName == "" {
				winName = win.ID
			}
			if win.Pool != "" && win.Pool != winName {
				winName = win.Pool + "/" + winName
			}
			if win.Kind != "" && win.Kind != win.ID {
				winName += " (" + win.Kind + ")"
			}
			remStr := "-"
			if win.RemainingPct != nil {
				remStr = fmt.Sprintf("%.1f%%", *win.RemainingPct)
			}
			usedStr := "-"
			if win.UsedPct != nil {
				usedStr = fmt.Sprintf("%.1f%%", *win.UsedPct)
			}
			resetStr := "-"
			if win.ResetAt != "" {
				resetStr = win.ResetAt
			}
			note := p.Source
			if wi == 0 && p.Summary != "" {
				if note != "" {
					note += " | " + p.Summary
				} else {
					note = p.Summary
				}
			}
			if wi == 0 && p.Plan != "" {
				if note != "" {
					note += " (" + p.Plan + ")"
				} else {
					note = p.Plan
				}
			}
			if p.Stale {
				note = strings.TrimSpace(note + " [stale]")
			}
			if note == "" {
				note = "-"
			}
			if err := writeRow(p.ID, harnessCol, p.Status, winName, remStr, usedStr, resetStr, note); err != nil {
				return err
			}
		}
	}
	if rep.Truncated {
		if _, err := io.WriteString(w, "Note: output truncated to stay within 512 KiB / 64-entry limits.\n"); err != nil {
			return err
		}
	}
	return nil
}
