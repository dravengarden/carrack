package googledrive

import (
	"bytes"
	"encoding/xml"
	"errors"
	"io"
	"net/url"
	"strings"
)

func parseConfirmationForm(
	content []byte,
	base *url.URL,
	reference string,
) (*url.URL, bool, error) {
	decoder := xml.NewDecoder(bytes.NewReader(content))
	decoder.Strict = false
	decoder.AutoClose = xml.HTMLAutoClose
	decoder.Entity = xml.HTMLEntity

	var action string
	fields := make(url.Values)
	inForm := false
	for {
		token, err := decoder.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, false, err
		}
		switch element := token.(type) {
		case xml.StartElement:
			switch strings.ToLower(element.Name.Local) {
			case "form":
				inForm = true
				action = attribute(element.Attr, "action")
				fields = make(url.Values)
			case "input":
				if inForm {
					name := attribute(element.Attr, "name")
					if name != "" {
						fields.Set(name, attribute(element.Attr, "value"))
					}
				}
			}
		case xml.EndElement:
			if inForm && strings.EqualFold(element.Name.Local, "form") {
				confirmation, matched, err := buildConfirmationURL(action, fields, base, reference)
				if err != nil || matched {
					return confirmation, matched, err
				}
				inForm = false
			}
		}
	}
	if inForm {
		return buildConfirmationURL(action, fields, base, reference)
	}
	return nil, false, nil
}

func buildConfirmationURL(
	action string,
	fields url.Values,
	base *url.URL,
	reference string,
) (*url.URL, bool, error) {
	if action == "" || fields.Get("id") != reference || fields.Get("export") != "download" ||
		fields.Get("confirm") != "t" || fields.Get("uuid") == "" {
		return nil, false, nil
	}
	confirmation, err := base.Parse(action)
	if err != nil {
		return nil, false, err
	}
	query := confirmation.Query()
	for _, name := range []string{"id", "export", "confirm", "uuid"} {
		query.Set(name, fields.Get(name))
	}
	confirmation.RawQuery = query.Encode()
	return confirmation, true, nil
}

func attribute(attributes []xml.Attr, name string) string {
	for _, candidate := range attributes {
		if strings.EqualFold(candidate.Name.Local, name) {
			return candidate.Value
		}
	}
	return ""
}
