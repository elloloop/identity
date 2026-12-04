package email

import "reflect"

// legalURLFunc names the function the legal partial reads its two addresses
// with.
const legalURLFunc = "legalURL"

// legalURL is the string field or map entry called name of data, or "" when
// data has none. The partial ends every template, and Render is public: a
// caller that passes a struct or map made before the legal links existed must
// still render, as an address it does not carry is simply not linked.
func legalURL(data any, name string) string {
	v := reflect.ValueOf(data)
	for v.IsValid() && (v.Kind() == reflect.Pointer || v.Kind() == reflect.Interface) {
		if v.IsNil() {
			return ""
		}
		v = v.Elem()
	}
	var field reflect.Value
	switch {
	case !v.IsValid():
		return ""
	case v.Kind() == reflect.Struct:
		field = v.FieldByName(name)
	case v.Kind() == reflect.Map && v.Type().Key().Kind() == reflect.String:
		field = v.MapIndex(reflect.ValueOf(name).Convert(v.Type().Key()))
	default:
		return ""
	}
	for field.IsValid() && field.Kind() == reflect.Interface && !field.IsNil() {
		field = field.Elem()
	}
	if !field.IsValid() || field.Kind() != reflect.String {
		return ""
	}
	return field.String()
}
