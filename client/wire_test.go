package client

import (
	"bytes"
	jsonv1 "encoding/json"
	"encoding/json/v2"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/deploys-app/api"
)

// collectTypes records every api struct reachable from t, following interface
// methods, so types added to the contract are covered automatically.
func collectTypes(t reflect.Type, seen map[reflect.Type]bool) {
	if seen[t] || t == reflect.TypeFor[time.Time]() {
		return
	}
	seen[t] = true
	switch t.Kind() {
	case reflect.Interface:
		for m := range t.Methods() {
			for in := range m.Type.Ins() {
				collectTypes(in, seen)
			}
			for out := range m.Type.Outs() {
				collectTypes(out, seen)
			}
		}
	case reflect.Pointer, reflect.Slice, reflect.Array, reflect.Map:
		collectTypes(t.Elem(), seen)
	case reflect.Struct:
		for f := range t.Fields() {
			collectTypes(f.Type, seen)
		}
	}
}

// fill sets v recursively. With values it uses non-zero data; without, it uses
// allocated but empty data (pointers to zero, empty slices and maps).
func fill(v reflect.Value, values bool, depth int) {
	if depth > 8 || !v.CanSet() {
		return
	}
	if v.Type() == reflect.TypeFor[time.Time]() {
		if values {
			v.Set(reflect.ValueOf(time.Date(2026, 1, 2, 3, 4, 5, 678e6, time.UTC)))
		}
		return
	}
	switch v.Kind() {
	case reflect.Pointer:
		v.Set(reflect.New(v.Type().Elem()))
		fill(v.Elem(), values, depth+1)
	case reflect.Slice:
		n := 0
		if values {
			n = 2
		}
		v.Set(reflect.MakeSlice(v.Type(), n, n))
		for i := range n {
			fill(v.Index(i), values, depth+1)
		}
	case reflect.Array:
		for i := range v.Len() {
			fill(v.Index(i), values, depth+1)
		}
	case reflect.Map:
		v.Set(reflect.MakeMap(v.Type()))
		if values {
			e := reflect.New(v.Type().Elem()).Elem()
			fill(e, values, depth+1)
			v.SetMapIndex(reflect.ValueOf("k").Convert(v.Type().Key()), e)
		}
	case reflect.Struct:
		for i := range v.NumField() {
			fill(v.Field(i), values, depth+1)
		}
	case reflect.String:
		if values {
			v.SetString("x<&>\u2028ไทย")
		}
	case reflect.Int, reflect.Int64:
		if values {
			v.SetInt(1)
		}
	case reflect.Float64:
		if values {
			v.SetFloat(1.5e-7)
		}
	case reflect.Bool:
		v.SetBool(values)
	}
}

// TestWireMatchesV1 checks that every contract type encodes to the same JSON
// value under v1 (still used by arpc on the server) and the client's v2 options,
// and that both decode it to the same Go value.
func TestWireMatchesV1(t *testing.T) {
	seen := map[reflect.Type]bool{}
	collectTypes(reflect.TypeFor[api.Interface](), seen)
	collectTypes(reflect.TypeFor[api.ChangeEventPayload](), seen)

	pkg := reflect.TypeFor[api.Empty]().PkgPath()
	n := 0
	for typ := range seen {
		if typ.Kind() != reflect.Struct || typ.PkgPath() != pkg {
			continue
		}
		n++
		zero, empty, filled := reflect.New(typ), reflect.New(typ), reflect.New(typ)
		fill(empty.Elem(), false, 0)
		fill(filled.Elem(), true, 0)

		for name, v := range map[string]reflect.Value{"zero": zero, "empty": empty, "filled": filled} {
			b1, err1 := jsonv1.Marshal(v.Interface())
			b2, err2 := json.Marshal(v.Interface(), requestOptions)
			if err1 != nil || err2 != nil {
				t.Errorf("%s %s: marshal v1: %v, v2: %v", typ, name, err1, err2)
				continue
			}
			var j1, j2 any
			if err := jsonv1.Unmarshal(b1, &j1); err != nil {
				t.Fatal(err)
			}
			if err := jsonv1.Unmarshal(b2, &j2); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(j1, j2) {
				t.Errorf("%s %s:\n v1 %s\n v2 %s", typ, name, b1, b2)
			}

			d1, d2 := reflect.New(typ), reflect.New(typ)
			err1 = jsonv1.Unmarshal(b1, d1.Interface())
			err2 = json.Unmarshal(b1, d2.Interface())
			if (err1 == nil) != (err2 == nil) || !reflect.DeepEqual(d1.Interface(), d2.Interface()) {
				t.Errorf("%s %s: decode differs, v1: %v, v2: %v\n %s", typ, name, err1, err2, b1)
			}
		}
	}
	if n < 300 {
		t.Fatalf("only %d types reached; the type walk is broken", n)
	}
}

func TestInvokeWire(t *testing.T) {
	var reqBody []byte
	resp := ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqBody, _ = io.ReadAll(r.Body)
		io.WriteString(w, resp)
	}))
	defer srv.Close()
	c := &Client{Endpoint: srv.URL + "/"}

	resp = `{"ok":true,"result":{"project":"p","items":null,"unknown":1}}` + "\n"
	res, err := c.Alert().List(t.Context(), &api.AlertList{Project: "p"})
	if err != nil || res.Project != "p" {
		t.Fatalf("result = %+v, %v", res, err)
	}

	resp = `{"ok":true,"result":null}`
	if _, err := c.Alert().List(t.Context(), &api.AlertList{Project: "p"}); err != nil {
		t.Fatalf("null result: %v", err)
	}

	resp = `{"ok":false,"error":{"message":"` + api.ErrProjectNotFound.Error() + `"}}`
	if _, err := c.Alert().List(t.Context(), &api.AlertList{Project: "p"}); !errors.Is(err, api.ErrProjectNotFound) {
		t.Fatalf("error = %v", err)
	}

	resp = `{"ok":true,"result":{}}`
	deploy := &api.DeploymentDeploy{Project: "project", Location: "loc", Name: "name", Image: "nginx", Args: []string{}}
	if _, err := c.Deployment().Deploy(t.Context(), deploy); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"env":null`, `"command":null`, `"args":[]`} {
		if !strings.Contains(string(reqBody), want) {
			t.Errorf("request missing %s: %s", want, bytes.TrimSpace(reqBody))
		}
	}
}
