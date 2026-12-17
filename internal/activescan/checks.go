package activescan

// registry holds every implemented active check in a stable order. A check
// joins the registry only when its detection, confirmation, false-positive
// guards, and fixture tests are complete (see design doc phases).
var registry = []Check{
	sqliCheck,
	xssCheck,
	traversalCheck,
	sstiCheck,
	cmdInjectionCheck,
	ssrfCheck,
	openRedirectCheck,
	xxeCheck,
	ldapCheck,
	xpathCheck,
	nosqlCheck,
	jwtCheck,
	graphqlCheck,
	cacheDeceptionCheck,
	deserializationCheck,
	fileUploadCheck,
	domXSSCheck,
	requestSmugglingCheck,
	cachePoisonCheck,
	crlfCheck,
	hostHeaderCheck,
	ssiCheck,
	viewStateCheck,
	prototypePollutionCheck,
	cssInjectionCheck,
	react2ShellCheck,
	phpInjectionCheck,
	ssjsInjectionCheck,
	pythonInjectionCheck,
	rubyInjectionCheck,
	perlInjectionCheck,
	genericCodeInjectionCheck,
	elInjectionCheck,
	cstiCheck,
	xmlInjectionCheck,
	xmlEntityExpansionCheck,
	smtpHeaderInjectionCheck,
	httpPutEnabledCheck,
	httpTraceEnabledCheck,
	requestURLOverrideCheck,
	corsActiveCheck,
	openAPIActiveCheck,
	backupFileActiveCheck,
	sourceDisclosureActiveCheck,
	oobResourceLoadCheck,
	filePathManipulationCheck,
	clientSideDesyncCheck,
	graphqlSuggestionsCheck,
	graphqlContentTypeCheck,
	brokenAccessControlCheck,
	inputReturnedReflectedCheck,
	inputTransformationReflectedCheck,
	linkManipulationReflectedCheck,
	formActionHijackingReflectedCheck,
	hppReflectedCheck,
	sqliSecondOrderCheck,
	xssStoredActiveCheck,
	openRedirectStoredCheck,
	cssInjectionStoredCheck,
	linkManipulationStoredCheck,
	formActionHijackingStoredCheck,
	hppStoredCheck,
	inputReturnedStoredCheck,
	inputTransformationStoredCheck,
	jsInjectionDOMCheck,
	openRedirectDOMCheck,
	websocketPoisoningDOMCheck,
	localFilePathDOMCheck,
	xpathInjectionDOMCheck,
	jsonInjectionDOMCheck,
	cookieManipulationDOMCheck,
	ajaxHeaderDOMCheck,
	dosDOMCheck,
	webMessageDOMCheck,
	storageManipulationDOMCheck,
	linkManipulationDOMCheck,
	documentDomainDOMCheck,
	domDataManipulationCheck,
	legacyPolicyFilesCheck,
	graphqlEndpointActiveCheck,
	hiddenHTTP2Check,
}

// flatIndex returns the flattened evidence index across group results.
func flatIndex(groups [][]*ProbeResult, g, i int) int {
	n := 0
	for x := 0; x < g && x < len(groups); x++ {
		n += len(groups[x])
	}
	return n + i
}

// AllChecks returns a copy of the check registry.
func AllChecks() []Check {
	out := make([]Check, len(registry))
	copy(out, registry)
	return out
}

// ChecksFor resolves the effective check set for a config + preset.
func ChecksFor(cfg Config) []Check {
	preset := PresetByID(cfg.Preset)
	allowed := map[string]bool{}
	for _, id := range preset.DefaultChecks {
		allowed[id] = true
	}
	wantAll := len(preset.DefaultChecks) == 0
	var out []Check
	for _, c := range AllChecks() {
		if len(cfg.Checks) > 0 {
			skip := true
			for _, id := range cfg.Checks {
				if id == c.ID {
					skip = false
					break
				}
			}
			if skip {
				continue
			}
		} else if !wantAll && !allowed[c.ID] {
			continue
		}
		out = append(out, c)
	}
	return out
}
