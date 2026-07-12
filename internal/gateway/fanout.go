package gateway

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"net/http/httputil"
	"slices"
	"sort"
	"strconv"
	"strings"
)

const maxFanoutResponseBytes = int64(64 << 20)

type bufferedUpstreamResponse struct {
	header http.Header
	status int
	body   []byte
}

type limitedResponseRecorder struct {
	header   http.Header
	status   int
	body     bytes.Buffer
	limit    int64
	exceeded bool
}

func newLimitedResponseRecorder(limit int64) *limitedResponseRecorder {
	return &limitedResponseRecorder{header: make(http.Header), limit: limit}
}

func (r *limitedResponseRecorder) Header() http.Header {
	return r.header
}

func (r *limitedResponseRecorder) WriteHeader(status int) {
	if r.status == 0 {
		r.status = status
	}
}

func (r *limitedResponseRecorder) Write(value []byte) (int, error) {
	if r.status == 0 {
		r.status = http.StatusOK
	}
	remaining := r.limit - int64(r.body.Len())
	if int64(len(value)) > remaining {
		r.exceeded = true
		if remaining > 0 {
			_, _ = r.body.Write(value[:remaining])
		}
		return len(value), nil
	}
	_, _ = r.body.Write(value)
	return len(value), nil
}

func (r *limitedResponseRecorder) Flush() {}

type lokiEnvelope struct {
	Status string `json:"status"`
	Data   struct {
		ResultType    string          `json:"resultType"`
		Result        json.RawMessage `json:"result"`
		EncodingFlags []string        `json:"encodingFlags"`
	} `json:"data"`
}

type lokiStream struct {
	Stream map[string]string   `json:"stream"`
	Values [][]json.RawMessage `json:"values"`
}

type lokiEntry struct {
	streamKey string
	stream    map[string]string
	value     []json.RawMessage
	timestamp int64
	uniqueKey string
}

func (s *Server) serveFanout(w http.ResponseWriter, request *http.Request, proxy *httputil.ReverseProxy, parameters *requestParameters, plan rewritePlan) {
	responses := make([]bufferedUpstreamResponse, 0, len(plan.values))
	remaining := maxFanoutResponseBytes
	for _, value := range plan.values {
		clone := request.Clone(request.Context())
		urlCopy := *request.URL
		clone.URL = &urlCopy
		// Let the Go transport negotiate and transparently decompress each
		// branch response so the gateway can merge JSON regardless of the
		// client's accepted encodings.
		clone.Header.Del("Accept-Encoding")
		cloneParameters := parameters.clone(clone)
		cloneParameters.replace(plan.parameter, []string{value}, plan.location)
		cloneParameters.commit()

		recorder := newLimitedResponseRecorder(remaining)
		proxy.ServeHTTP(recorder, clone)
		if recorder.exceeded {
			writeError(w, http.StatusBadGateway, fmt.Sprintf("fanout responses exceed %d bytes", maxFanoutResponseBytes))
			return
		}
		status := recorder.status
		if status == 0 {
			status = http.StatusOK
		}
		body := recorder.body.Bytes()
		remaining -= int64(len(body))
		responses = append(responses, bufferedUpstreamResponse{header: recorder.header.Clone(), status: status, body: body})
		if status < http.StatusOK || status >= http.StatusMultipleChoices {
			writeBufferedResponse(w, responses[len(responses)-1])
			return
		}
	}

	var body []byte
	var err error
	switch plan.merge {
	case mergeLokiStreams:
		body, err = mergeLokiStreamResponses(responses, parameters)
	case mergeStringData:
		body, err = mergeStringDataResponses(responses)
	case mergeLokiIndexStats:
		body, err = mergeLokiIndexStatsResponses(responses)
	default:
		err = fmt.Errorf("unknown fanout merge kind %d", plan.merge)
	}
	if err != nil {
		writeError(w, http.StatusBadGateway, "merge upstream responses: "+err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

type lokiIndexStats struct {
	Streams uint64 `json:"streams"`
	Chunks  uint64 `json:"chunks"`
	Bytes   uint64 `json:"bytes"`
	Entries uint64 `json:"entries"`
}

func mergeLokiIndexStatsResponses(responses []bufferedUpstreamResponse) ([]byte, error) {
	var result lokiIndexStats
	for _, response := range responses {
		var branch lokiIndexStats
		if err := json.Unmarshal(response.body, &branch); err != nil {
			return nil, fmt.Errorf("decode Loki index statistics response: %w", err)
		}
		var ok bool
		result.Streams, ok = addUint64(result.Streams, branch.Streams)
		if !ok {
			return nil, fmt.Errorf("merge Loki index statistics: streams overflow")
		}
		result.Chunks, ok = addUint64(result.Chunks, branch.Chunks)
		if !ok {
			return nil, fmt.Errorf("merge Loki index statistics: chunks overflow")
		}
		result.Bytes, ok = addUint64(result.Bytes, branch.Bytes)
		if !ok {
			return nil, fmt.Errorf("merge Loki index statistics: bytes overflow")
		}
		result.Entries, ok = addUint64(result.Entries, branch.Entries)
		if !ok {
			return nil, fmt.Errorf("merge Loki index statistics: entries overflow")
		}
	}
	return json.Marshal(result)
}

func addUint64(left, right uint64) (uint64, bool) {
	if right > math.MaxUint64-left {
		return 0, false
	}
	return left + right, true
}

func mergeLokiStreamResponses(responses []bufferedUpstreamResponse, parameters *requestParameters) ([]byte, error) {
	entries := make([]lokiEntry, 0)
	seen := make(map[string]struct{})
	var encodingFlags []string
	for index, response := range responses {
		var envelope lokiEnvelope
		if err := json.Unmarshal(response.body, &envelope); err != nil {
			return nil, fmt.Errorf("decode Loki response: %w", err)
		}
		if envelope.Status != "success" || envelope.Data.ResultType != "streams" {
			return nil, fmt.Errorf("expected a successful streams response, got status %q and result type %q", envelope.Status, envelope.Data.ResultType)
		}
		if index == 0 {
			encodingFlags = append([]string(nil), envelope.Data.EncodingFlags...)
		} else if !slices.Equal(encodingFlags, envelope.Data.EncodingFlags) {
			return nil, fmt.Errorf("loki fanout responses have inconsistent encoding flags")
		}
		var streams []lokiStream
		if err := json.Unmarshal(envelope.Data.Result, &streams); err != nil {
			return nil, fmt.Errorf("decode Loki streams: %w", err)
		}
		for _, stream := range streams {
			streamJSON, err := json.Marshal(stream.Stream)
			if err != nil {
				return nil, fmt.Errorf("encode Loki stream labels: %w", err)
			}
			streamKey := string(streamJSON)
			for _, value := range stream.Values {
				if len(value) < 2 {
					return nil, fmt.Errorf("loki stream entry contains %d fields", len(value))
				}
				var timestampString string
				if err := json.Unmarshal(value[0], &timestampString); err != nil {
					return nil, fmt.Errorf("decode Loki timestamp: %w", err)
				}
				timestamp, err := strconv.ParseInt(timestampString, 10, 64)
				if err != nil {
					return nil, fmt.Errorf("parse Loki timestamp %q: %w", timestampString, err)
				}
				valueJSON, err := json.Marshal(value)
				if err != nil {
					return nil, fmt.Errorf("encode Loki stream entry: %w", err)
				}
				uniqueKey := streamKey + "\x00" + string(valueJSON)
				if _, exists := seen[uniqueKey]; exists {
					continue
				}
				seen[uniqueKey] = struct{}{}
				entries = append(entries, lokiEntry{streamKey: streamKey, stream: stream.Stream, value: value, timestamp: timestamp, uniqueKey: uniqueKey})
			}
		}
	}

	direction := "backward"
	if values, _, exists, _ := parameters.values("direction"); exists && len(values) == 1 {
		direction = strings.ToLower(values[0])
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].timestamp == entries[j].timestamp {
			return entries[i].uniqueKey < entries[j].uniqueKey
		}
		if direction == "forward" {
			return entries[i].timestamp < entries[j].timestamp
		}
		return entries[i].timestamp > entries[j].timestamp
	})
	limit := 100
	if values, _, exists, _ := parameters.values("limit"); exists && len(values) == 1 {
		if parsed, err := strconv.Atoi(values[0]); err == nil && parsed >= 0 {
			limit = parsed
		}
	}
	if len(entries) > limit {
		entries = entries[:limit]
	}

	streamsByKey := make(map[string]*lokiStream)
	streamOrder := make([]string, 0)
	for _, entry := range entries {
		stream, exists := streamsByKey[entry.streamKey]
		if !exists {
			stream = &lokiStream{Stream: entry.stream}
			streamsByKey[entry.streamKey] = stream
			streamOrder = append(streamOrder, entry.streamKey)
		}
		stream.Values = append(stream.Values, entry.value)
	}
	sort.Strings(streamOrder)
	streams := make([]lokiStream, 0, len(streamOrder))
	for _, key := range streamOrder {
		streams = append(streams, *streamsByKey[key])
	}
	data := map[string]any{
		"resultType": "streams",
		"result":     streams,
	}
	if len(encodingFlags) > 0 {
		data["encodingFlags"] = encodingFlags
	}
	return json.Marshal(map[string]any{"status": "success", "data": data})
}

func mergeStringDataResponses(responses []bufferedUpstreamResponse) ([]byte, error) {
	values := make(map[string]struct{})
	for _, response := range responses {
		var envelope struct {
			Status string   `json:"status"`
			Data   []string `json:"data"`
		}
		if err := json.Unmarshal(response.body, &envelope); err != nil {
			return nil, fmt.Errorf("decode label response: %w", err)
		}
		if envelope.Status != "success" {
			return nil, fmt.Errorf("expected a successful label response, got status %q", envelope.Status)
		}
		for _, value := range envelope.Data {
			values[value] = struct{}{}
		}
	}
	result := make([]string, 0, len(values))
	for value := range values {
		result = append(result, value)
	}
	sort.Strings(result)
	return json.Marshal(map[string]any{"status": "success", "data": result})
}

func writeBufferedResponse(w http.ResponseWriter, response bufferedUpstreamResponse) {
	for name, values := range response.header {
		if strings.EqualFold(name, "Content-Length") {
			continue
		}
		for _, value := range values {
			w.Header().Add(name, value)
		}
	}
	w.WriteHeader(response.status)
	_, _ = w.Write(response.body)
}
