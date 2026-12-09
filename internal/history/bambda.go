package history

import (
	"fmt"
	"strings"
	"time"

	"github.com/dop251/goja"
	"github.com/vexar/vexar/internal/proxy"
)

// CompiledBambda evaluates a JavaScript predicate `(flow|e) => bool` and an optional
// custom column expression `(flow|e) => string` safely under an interrupt timeout.
type CompiledBambda struct {
	filterProg *goja.Program
	colProg    *goja.Program
}

// CompileBambda compiles filterExpr and optional colExpr (bare JS expression).
func CompileBambda(filterExpr, colExpr string) (*CompiledBambda, error) {
	cb := &CompiledBambda{}
	if strings.TrimSpace(filterExpr) != "" {
		wrapped := fmt.Sprintf("(function(flow, e){ return Boolean(%s); })", filterExpr)
		p, err := goja.Compile("bambda-filter.js", wrapped, false)
		if err != nil {
			return nil, fmt.Errorf("history bambda filter error: %w", err)
		}
		cb.filterProg = p
	}
	if strings.TrimSpace(colExpr) != "" {
		wrapped := fmt.Sprintf("(function(flow, e){ var v = (%s); return v === undefined || v === null ? '' : String(v); })", colExpr)
		p, err := goja.Compile("bambda-column.js", wrapped, false)
		if err != nil {
			return nil, fmt.Errorf("history bambda column error: %w", err)
		}
		cb.colProg = p
	}
	return cb, nil
}

// NeedsFilter reports whether Bambda has a row predicate.
func (cb *CompiledBambda) NeedsFilter() bool { return cb != nil && cb.filterProg != nil }

// NeedsColumn reports whether Bambda has a custom column script.
func (cb *CompiledBambda) NeedsColumn() bool { return cb != nil && cb.colProg != nil }

func flowJSObj(f *proxy.Flow) map[string]any {
	reqHdr := map[string]string{}
	for k, v := range f.Request.Headers {
		reqHdr[strings.ToLower(k)] = strings.Join(v, ", ")
	}
	respHdr := map[string]string{}
	for k, v := range f.Response.Headers {
		respHdr[strings.ToLower(k)] = strings.Join(v, ", ")
	}
	return map[string]any{
		"id":              f.ID,
		"method":          f.Method,
		"scheme":          f.Scheme,
		"host":            f.Host,
		"path":            f.Path,
		"url":             f.URL,
		"statusCode":      f.StatusCode,
		"length":          len(f.Response.Body),
		"durationMs":      f.Duration,
		"mime":            mimeOf(f),
		"edited":          f.Edited,
		"comment":         f.Comment,
		"highlight":       f.Highlight,
		"requestHeaders":  reqHdr,
		"responseHeaders": respHdr,
		"requestBody":     f.Request.DecodedBodyString(),
		"responseBody":    f.Response.DecodedBodyString(),
		"reqHeader":       func(name string) string { return reqHdr[strings.ToLower(name)] },
		"respHeader":      func(name string) string { return respHdr[strings.ToLower(name)] },
	}
}

// NewEvaluator creates a reusable VM-backed evaluator for scanning many flows
// without re-instantiating Goja runtimes per row.
func (cb *CompiledBambda) NewEvaluator() func(f *proxy.Flow, wantCol bool) (bool, string) {
	if cb == nil || (cb.filterProg == nil && cb.colProg == nil) {
		return func(*proxy.Flow, bool) (bool, string) { return true, "" }
	}
	vm := goja.New()
	vm.SetMaxCallStackSize(256)
	var filterFn, colFn goja.Callable
	if cb.filterProg != nil {
		if v, err := vm.RunProgram(cb.filterProg); err == nil {
			filterFn, _ = goja.AssertFunction(v)
		}
	}
	if cb.colProg != nil {
		if v, err := vm.RunProgram(cb.colProg); err == nil {
			colFn, _ = goja.AssertFunction(v)
		}
	}
	return func(f *proxy.Flow, wantCol bool) (bool, string) {
		if f == nil {
			return false, ""
		}
		vm.ClearInterrupt()
		timer := time.AfterFunc(25*time.Millisecond, func() { vm.Interrupt("bambda timeout") })
		defer timer.Stop()

		arg := vm.ToValue(flowJSObj(f))
		if cb.filterProg != nil {
			if filterFn == nil {
				return false, ""
			}
			res, err := filterFn(goja.Undefined(), arg, arg)
			if err != nil || !res.ToBoolean() {
				return false, ""
			}
		}
		var colVal string
		if wantCol && colFn != nil {
			if res, err := colFn(goja.Undefined(), arg, arg); err == nil {
				colVal = res.String()
			}
		}
		return true, colVal
	}
}

func (cb *CompiledBambda) Eval(f *proxy.Flow) (matched bool, colVal string) {
	return cb.NewEvaluator()(f, true)
}
