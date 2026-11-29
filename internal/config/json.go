package config

import (
	"bytes"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
)

// Decode decodes JSON into dst. It rejects duplicate object keys, unknown
// fields, and null values and omits raw input values from errors.
func Decode(data []byte, dst any) error {
	const maxJSONDepth = 64

	decoder := jsontext.NewDecoder(bytes.NewReader(data))
	for {
		token, err := decoder.ReadToken()
		if errors.Is(err, io.EOF) {
			break
		}

		if err != nil {
			return jsonError(err)
		}

		if token.Kind() == jsontext.KindNull {
			return fmt.Errorf("JSON null is not allowed near byte %d", decoder.InputOffset())
		}

		if decoder.StackDepth() > maxJSONDepth {
			return fmt.Errorf("JSON nesting exceeds %d levels", maxJSONDepth)
		}
	}

	return jsonError(json.Unmarshal(data, dst, json.RejectUnknownMembers(true)))
}

func jsonError(err error) error {
	if err == nil {
		return nil
	}

	if syntax, ok := errors.AsType[*jsontext.SyntacticError](err); ok {
		if errors.Is(err, jsontext.ErrDuplicateName) {
			return fmt.Errorf("duplicate JSON object key near byte %d", syntax.ByteOffset)
		}

		return fmt.Errorf("invalid JSON near byte %d", syntax.ByteOffset)
	}

	if semantic, ok := errors.AsType[*json.SemanticError](err); ok {
		if errors.Is(err, json.ErrUnknownName) {
			return fmt.Errorf("unknown JSON field near byte %d", semantic.ByteOffset)
		}

		return fmt.Errorf("invalid JSON value near byte %d", semantic.ByteOffset)
	}

	return errors.New("invalid or incomplete JSON document")
}
