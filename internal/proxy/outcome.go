package proxy

import "strings"

// Exchange outcomes classify how one outbound request ended. A timeout or
// transport failure is an operational result, never evidence that a checked
// vulnerability is absent.
const (
	OutcomeResponse        = "response"
	OutcomeTimeout         = "timeout"
	OutcomeConnectionError = "connection-error"
	OutcomeTLSError        = "tls-error"
	OutcomeTransportError  = "transport-error"
	OutcomeSkipped         = "skipped"
)

// ClassifyFlowOutcome returns the outcome for a completed sender exchange.
func ClassifyFlowOutcome(f *Flow) string {
	if f == nil {
		return OutcomeTransportError
	}
	if f.Error == "" {
		return OutcomeResponse
	}
	return ClassifyErrorMessage(f.Error)
}

// ClassifyErrorMessage maps a transport error string to a stable outcome.
func ClassifyErrorMessage(msg string) string {
	m := strings.ToLower(msg)
	switch {
	case strings.Contains(m, "dropped by") ||
		strings.Contains(m, "request budget exhausted") ||
		strings.Contains(m, "circuit breaker") ||
		strings.Contains(m, "skipped"):
		return OutcomeSkipped
	case strings.Contains(m, "tls") ||
		strings.Contains(m, "certificate") ||
		strings.Contains(m, "x509") ||
		strings.Contains(m, "handshake"):
		return OutcomeTLSError
	case strings.Contains(m, "timeout") ||
		strings.Contains(m, "timed out") ||
		strings.Contains(m, "deadline exceeded") ||
		strings.Contains(m, "awaiting headers") ||
		strings.Contains(m, "awaiting response headers"):
		return OutcomeTimeout
	case strings.Contains(m, "no such host") ||
		strings.Contains(m, "dial tcp") ||
		strings.Contains(m, "dial udp") ||
		strings.Contains(m, "connection refused") ||
		strings.Contains(m, "connection reset") ||
		strings.Contains(m, "network is unreachable") ||
		strings.Contains(m, "i/o timeout"):
		return OutcomeConnectionError
	default:
		return OutcomeTransportError
	}
}
