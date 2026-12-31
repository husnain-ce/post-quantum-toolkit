// SPDX-License-Identifier: AGPL-3.0-only

package answers

import (
	_ "embed"
	"html/template"
)

//go:embed report.html.tmpl
var reportSource string

var htmlReport = template.Must(template.New("report").Parse(reportSource))
