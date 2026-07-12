package gateway

import (
	"bytes"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"
)

type parameterLocation int

const (
	locationQuery parameterLocation = iota
	locationForm
)

type requestParameters struct {
	request *http.Request
	query   url.Values
	form    url.Values
	hasForm bool
}

func readRequestParameters(request *http.Request, maxBodyBytes int64) (*requestParameters, error) {
	parameters := &requestParameters{
		request: request,
		query:   request.URL.Query(),
	}

	if request.Method != http.MethodPost || request.Body == nil || request.ContentLength == 0 {
		return parameters, nil
	}
	mediaType, _, err := mime.ParseMediaType(request.Header.Get("Content-Type"))
	if err != nil {
		return nil, fmt.Errorf("parse content type: %w", err)
	}
	if mediaType != "application/x-www-form-urlencoded" {
		return nil, fmt.Errorf("unsupported POST content type %q", mediaType)
	}
	originalBody := request.Body
	body, err := io.ReadAll(io.LimitReader(originalBody, maxBodyBytes+1))
	closeErr := originalBody.Close()
	if err != nil {
		return nil, fmt.Errorf("read request body: %w", err)
	}
	if closeErr != nil {
		return nil, fmt.Errorf("close request body: %w", closeErr)
	}
	if int64(len(body)) > maxBodyBytes {
		return nil, fmt.Errorf("request body exceeds %d bytes", maxBodyBytes)
	}
	parameters.form, err = url.ParseQuery(string(body))
	if err != nil {
		return nil, fmt.Errorf("parse request body: %w", err)
	}
	parameters.hasForm = true
	return parameters, nil
}

func (p *requestParameters) values(name string) ([]string, parameterLocation, bool, error) {
	queryValues, inQuery := p.query[name]
	formValues, inForm := p.form[name]
	if inQuery && inForm {
		return nil, 0, false, fmt.Errorf("parameter %q cannot appear in both URL and form body", name)
	}
	if inForm {
		return append([]string(nil), formValues...), locationForm, true, nil
	}
	if inQuery {
		return append([]string(nil), queryValues...), locationQuery, true, nil
	}
	return nil, p.defaultLocation(), false, nil
}

func (p *requestParameters) replace(name string, values []string, location parameterLocation) {
	if location == locationForm {
		p.form[name] = append([]string(nil), values...)
		delete(p.query, name)
		return
	}
	p.query[name] = append([]string(nil), values...)
	delete(p.form, name)
}

func (p *requestParameters) commit() {
	p.request.URL.RawQuery = p.query.Encode()
	if !p.hasForm {
		return
	}
	encoded := p.form.Encode()
	p.request.Body = io.NopCloser(bytes.NewBufferString(encoded))
	p.request.ContentLength = int64(len(encoded))
	p.request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	p.request.Header.Set("Content-Length", fmt.Sprintf("%d", len(encoded)))
}

func (p *requestParameters) clone(request *http.Request) *requestParameters {
	return &requestParameters{
		request: request,
		query:   cloneValues(p.query),
		form:    cloneValues(p.form),
		hasForm: p.hasForm,
	}
}

func (p *requestParameters) defaultLocation() parameterLocation {
	if p.request.Method == http.MethodPost && p.hasForm {
		return locationForm
	}
	return locationQuery
}

func singleValue(values []string, name string, required bool) (string, error) {
	if len(values) == 0 {
		if required {
			return "", fmt.Errorf("parameter %q is required", name)
		}
		return "", nil
	}
	if len(values) != 1 {
		return "", fmt.Errorf("parameter %q must appear exactly once", name)
	}
	if strings.TrimSpace(values[0]) == "" {
		return "", fmt.Errorf("parameter %q cannot be empty", name)
	}
	return values[0], nil
}

func cloneValues(values url.Values) url.Values {
	if values == nil {
		return nil
	}
	result := make(url.Values, len(values))
	for name, entries := range values {
		result[name] = append([]string(nil), entries...)
	}
	return result
}
