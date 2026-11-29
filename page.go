package main

import (
	_ "embed"
	"html"
	"strings"
)

//go:embed web/landing.html
var landingTemplate string

//go:embed web/index.html
var page string

//go:embed web/app.js
var script string

//go:embed web/enroll.css
var stylesheet string

func safeOperatorName(operatorName string) string {
	name := strings.TrimSpace(operatorName)
	if name == "" {
		return "Not specified"
	}
	return name
}

func landingPage(operatorName string) string {
	var links strings.Builder
	for _, id := range providerOrder {
		p := providers[id]
		links.WriteString(`<a class="provider-option" href="/`)
		links.WriteString(html.EscapeString(p.ID))
		links.WriteString(`/"><span class="provider-copy"><span class="provider-title">`)
		links.WriteString(html.EscapeString(p.Name))
		links.WriteString(`</span><span class="provider-summary">`)
		links.WriteString(html.EscapeString(p.Summary))
		links.WriteString(`</span></span><span class="provider-arrow" aria-hidden="true">→</span></a>`)
	}
	out := strings.ReplaceAll(landingTemplate, "{{OPERATOR_NAME}}", html.EscapeString(safeOperatorName(operatorName)))
	return strings.Replace(out, "{{PROVIDER_LINKS}}", links.String(), 1)
}

func providerPage(p providerSpec, operatorName string) string {
	howApprove := "Copy the code and approve access on the displayed " + p.Vendor + " destination."
	if p.Mode == modePKCEPaste {
		howApprove = "Open the " + p.Vendor + " sign-in page, approve access, and paste the confirmation code back here."
	} else if p.Mode == modeDeviceHybrid {
		howApprove = "Open the " + p.Vendor + " sign-in page to approve access (the code is prefilled or can be copied)."
	}
	legalVendor := p.LegalVendor
	if legalVendor == "" {
		legalVendor = p.Vendor
	}
	replacer := strings.NewReplacer(
		"{{OPERATOR_NAME}}", html.EscapeString(safeOperatorName(operatorName)),
		"{{PROVIDER_ID}}", html.EscapeString(p.ID),
		"{{PROVIDER_MODE}}", html.EscapeString(p.Mode),
		"{{PROVIDER_NAME}}", html.EscapeString(p.Name),
		"{{VENDOR_NAME}}", html.EscapeString(p.Vendor),
		"{{LEGAL_VENDOR}}", html.EscapeString(legalVendor),
		"{{DESTINATION}}", html.EscapeString(p.Destination),
		"{{APPROVE_STEP}}", html.EscapeString(p.ApproveStep),
		"{{REVOKE_HINT}}", html.EscapeString(p.RevokeHint),
		"{{HOW_APPROVE}}", html.EscapeString(howApprove),
		"{{PASTE_HINT}}", html.EscapeString(p.PasteHint),
	)
	return replacer.Replace(page)
}

// enrollmentPage renders the Codex enrollment page (used by legacy tests/callers).
func enrollmentPage(operatorName string) string {
	return providerPage(providers["codex"], operatorName)
}
