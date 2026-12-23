// Package errclass classifies upstream/transport errors and redacts secrets.
package errclass

import (
	"regexp"
	"strings"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
)

type Class string

const (
	ClassAuth         Class = "auth_failure"
	ClassInvalidModel Class = "invalid_model"
	ClassUnsupported  Class = "unsupported_protocol_or_parameter"
	ClassRateLimit    Class = "rate_limit"
	ClassQuota        Class = "quota_exhaustion"
	ClassBilling      Class = "billing"
	ClassUpstream     Class = "upstream_server_failure"
	ClassNetwork      Class = "timeout_or_network_failure"
	ClassTranslation  Class = "translation_failure"
)

type Error struct {
	Class      Class
	Message    string
	StatusCode int
	Retryable  bool
}

func (e *Error) Error() string {
	return string(e.Class) + ": " + e.Message
}

// FromStatus classifies an upstream HTTP status for CPA failover and cooldowns.
func FromStatus(status int, message string) *Error {
	msg := Redact(message)
	lowerMsg := strings.ToLower(msg)
	quota := strings.Contains(lowerMsg, "quota") ||
		strings.Contains(lowerMsg, "usage limit") ||
		strings.Contains(lowerMsg, "plan limit") ||
		strings.Contains(lowerMsg, "allowance") ||
		strings.Contains(lowerMsg, "exceeded")
	quotaClass := func(base Class) Class {
		if quota {
			return ClassQuota
		}
		return base
	}
	switch status {
	case 401:
		return &Error{Class: ClassAuth, Message: msg, StatusCode: status, Retryable: true}
	case 403:
		return &Error{Class: quotaClass(ClassAuth), Message: msg, StatusCode: status, Retryable: true}
	case 402:
		return &Error{Class: quotaClass(ClassBilling), Message: msg, StatusCode: status, Retryable: true}
	case 404:
		return &Error{Class: ClassInvalidModel, Message: msg, StatusCode: status}
	case 429:
		return &Error{Class: quotaClass(ClassRateLimit), Message: msg, StatusCode: status, Retryable: true}
	}
	if status >= 500 {
		return &Error{Class: ClassUpstream, Message: msg, StatusCode: status, Retryable: true}
	}
	return &Error{Class: ClassUnsupported, Message: msg, StatusCode: status}
}

func FromNetwork(err error) *Error {
	msg := ""
	if err != nil {
		msg = Redact(err.Error())
	}
	return &Error{Class: ClassNetwork, Message: msg, Retryable: true}
}

func Translation(msg string) *Error {
	return &Error{Class: ClassTranslation, Message: Redact(msg)}
}

func UpstreamFallback(msg string) *Error {
	return &Error{Class: ClassUpstream, Message: Redact(msg), Retryable: true}
}

func ToEnvelopeError(e *Error) pluginabi.Error {
	status := e.StatusCode
	if status == 0 {
		switch e.Class {
		case ClassUnsupported, ClassTranslation:
			status = 400
		}
	}
	return pluginabi.Error{
		Code:       string(e.Class),
		Message:    Redact(e.Message),
		Retryable:  e.Retryable,
		HTTPStatus: status,
	}
}

var (
	bearerRe     = regexp.MustCompile(`(?i)bearer[ \t]*[^\s,"']*`)
	arkKeyRe     = regexp.MustCompile(`\bark-[A-Za-z0-9_\-]{8,}\b`)
	volcAKRe     = regexp.MustCompile(`\bAK(?:TP|LT)[A-Za-z0-9+/=_\-]{8,}\b`)
	headerKeyRe  = regexp.MustCompile(`(?i)(?:x-api-key|x-security-token|x-anthropic-api-key|x-openai-api-key)["':= ]*[A-Za-z0-9_\-.+/=]+`)
	queryKeyRe   = regexp.MustCompile(`(?i)([?&](?:api[_-]?key|key|access[_-]?token|token|secret|signature)=)[^\s&"']+`)
	headerNameRe = regexp.MustCompile(`(?i)^(?:x-api-key|x-security-token|x-anthropic-api-key|x-openai-api-key)`)
)

func redactHeaderKey(match string) string {
	loc := headerNameRe.FindStringIndex(match)
	if loc == nil {
		return match
	}
	name := strings.ToLower(match[loc[0]:loc[1]])
	value := strings.TrimLeft(match[loc[1]:], "\"':= ")
	hasDigit := false
	for _, r := range value {
		if r >= '0' && r <= '9' {
			hasDigit = true
			break
		}
	}
	if name == "x-security-token" {
		if len(value) < 8 {
			return match
		}
	} else if !hasDigit || len(value) < 8 {
		return match
	}
	return match[:len(match)-len(value)] + "[redacted]"
}

// Redact strips bearer tokens, Ark API keys, Volcengine AKTP/AKLT keys,
// security tokens, provider API key headers, and query-string secrets.
func Redact(msg string) string {
	msg = bearerRe.ReplaceAllString(msg, "Bearer [redacted]")
	msg = arkKeyRe.ReplaceAllString(msg, "ark-[redacted]")
	msg = volcAKRe.ReplaceAllString(msg, "AK[redacted]")
	msg = headerKeyRe.ReplaceAllStringFunc(msg, redactHeaderKey)
	return queryKeyRe.ReplaceAllString(msg, "${1}[redacted]")
}
