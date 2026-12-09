package mcp

import (
	"reflect"
	"sort"
)

// Missing reports the dependency fields the host application did not wire.
// It reflects over Deps so a newly added dependency is covered automatically:
// a tool backed by a nil field degrades to a clean error, and the desktop
// contract test fails the build when the app forgets to wire one.
func (d Deps) Missing() []string {
	var missing []string
	v := reflect.ValueOf(d)
	t := v.Type()
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		if f.Type.Kind() != reflect.Func {
			continue
		}
		if v.Field(i).IsNil() {
			missing = append(missing, f.Name)
		}
	}
	sort.Strings(missing)
	return missing
}
