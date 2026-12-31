// SPDX-License-Identifier: Apache-2.0 OR MIT

package answers

import (
	_ "embed"
	"html/template"
)

//go:embed report.html.tmpl
var reportSource string

var htmlReport = template.Must(template.New("report").Parse(reportSource))
