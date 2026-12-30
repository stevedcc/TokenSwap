// See ../write.py.
package main

import (
	"bytes"
	"encoding/json"
	"os"
	"slices"

	yaml2 "gopkg.in/yaml.v2"
	yaml3 "gopkg.in/yaml.v3"
)

func must(text []byte, err error) string {
	if err != nil {
		panic(err)
	}
	return string(text)
}

func main() {
	values := map[string]string{}
	if err := json.Unmarshal([]byte(must(os.ReadFile(os.Args[1]))), &values); err != nil {
		panic(err)
	}
	names := []string{}
	for name := range values {
		names = append(names, name)
	}
	slices.Sort(names) // Go's maps have no order
	var outputs [][3]string
	for _, name := range names {
		document := map[string]any{"a": 1, "k": map[string]any{"in": []any{map[string]any{"p": values[name], "q": 2}}}, "z": 3}
		add := func(writer, text string) { outputs = append(outputs, [3]string{writer, name, text}) }
		indented := must(json.MarshalIndent(document, "", "  "))
		add("go json", must(json.Marshal(document)))
		add("go json, indented", indented)
		add("go json twice", must(json.Marshal(indented)))
		var buffer bytes.Buffer
		encoder := json.NewEncoder(&buffer)
		encoder.SetEscapeHTML(false)
		if err := encoder.Encode(document); err != nil {
			panic(err)
		}
		add("go json, no HTML escapes", buffer.String())
		add("go-yaml v2", must(yaml2.Marshal(document)))
		add("go-yaml v3", must(yaml3.Marshal(document)))
	}
	os.Stdout.WriteString(must(json.Marshal(outputs)))
}
