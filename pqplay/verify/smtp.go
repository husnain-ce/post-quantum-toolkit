// SPDX-License-Identifier: Apache-2.0 OR MIT

package verify

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
)

// Each offer needs its own SMTP conversation. A 220 after STARTTLS only
// permits TLS to begin. The TLS client must still complete the upgrade.
func startTLS(c net.Conn, sender string) (Answer, string) {
	r := bufio.NewReader(c)
	for _, step := range []struct {
		command string
		want    int
	}{
		{"", 220},
		{"EHLO " + sender, 250},
		{"STARTTLS", 220},
	} {
		if step.command != "" {
			if _, err := io.WriteString(c, step.command+"\r\n"); err != nil {
				return NoAnswer, err.Error()
			}
		}
		code, offered, err := smtpReply(r)
		if err != nil {
			return NoAnswer, err.Error()
		}
		if code != step.want {
			detail := fmt.Sprintf("SMTP %d after %q", code, step.command)
			if step.command == "STARTTLS" && code == 454 {
				return refused, detail
			}
			if step.command != "" && code >= 500 && code < 600 {
				return No, detail
			}
			return NoAnswer, detail
		}
		if step.want == 250 && !offered {
			return No, "EHLO reply omitted STARTTLS"
		}
	}
	if r.Buffered() != 0 {
		return NoAnswer, "unexpected data before TLS"
	}
	return Yes, "SMTP ready for TLS"
}

// RFC 5321 section 4.2. A continuation must use the same three digits.
// Bound both line length (ReadSlice) and the number of continuation lines.
func smtpReply(r *bufio.Reader) (int, bool, error) {
	var code int
	var offered bool
	for range 100 {
		line, err := r.ReadSlice('\n')
		if err != nil {
			return 0, false, err
		}
		if len(line) < 5 || line[len(line)-2] != '\r' {
			break
		}
		n, err := strconv.Atoi(string(line[:3]))
		if err != nil || n < 200 || n >= 600 || (code != 0 && code != n) {
			break
		}
		code = n
		text := string(line[3 : len(line)-2])
		if text == "" {
			return code, offered, nil
		}
		if text[0] != '-' && text[0] != ' ' {
			break
		}
		fields := strings.Fields(text[1:])
		if len(fields) > 0 && strings.EqualFold(fields[0], "STARTTLS") {
			offered = true
		}
		if text[0] == ' ' {
			return code, offered, nil
		}
	}
	return 0, false, errors.New("invalid or overlong SMTP reply")
}
