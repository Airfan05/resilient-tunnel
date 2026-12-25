package protocol

import (
	"encoding/json"
	"testing"
	"time"
)

func TestFrameEncodeDecode(t *testing.T) {
	req := HttpRequestPayload{
		StreamID:  "stream-123",
		Method:    "POST",
		URL:       "/api/webhook",
		Path:      "/api/webhook",
		Query:     "token=secret",
		Headers:   map[string][]string{"Content-Type": {"application/json"}},
		Body:      []byte(`{"event":"order.created"}`),
		Timestamp: time.Now(),
	}

	encoded, err := EncodeFrame(FrameHttpRequest, req)
	if err != nil {
		t.Fatalf("Failed to encode frame: %v", err)
	}

	var frame Frame
	if err := json.Unmarshal(encoded, &frame); err != nil {
		t.Fatalf("Failed to unmarshal outer frame: %v", err)
	}

	if frame.Type != FrameHttpRequest {
		t.Fatalf("Expected frame type %s, got %s", FrameHttpRequest, frame.Type)
	}

	decodedReq, err := DecodePayload[HttpRequestPayload](&frame)
	if err != nil {
		t.Fatalf("Failed to decode payload: %v", err)
	}

	if decodedReq.StreamID != req.StreamID {
		t.Errorf("Expected stream ID %s, got %s", req.StreamID, decodedReq.StreamID)
	}
	if string(decodedReq.Body) != string(req.Body) {
		t.Errorf("Expected body %s, got %s", string(req.Body), string(decodedReq.Body))
	}
}

func TestPingPongFrame(t *testing.T) {
	ping := PingPayload{
		Sequence:  42,
		Timestamp: time.Now().UnixNano(),
	}
	encoded, err := EncodeFrame(FramePing, ping)
	if err != nil {
		t.Fatalf("EncodeFrame ping error: %v", err)
	}

	var frame Frame
	if err := json.Unmarshal(encoded, &frame); err != nil {
		t.Fatalf("Unmarshal ping frame error: %v", err)
	}

	decodedPing, err := DecodePayload[PingPayload](&frame)
	if err != nil {
		t.Fatalf("DecodePayload ping error: %v", err)
	}

	if decodedPing.Sequence != 42 {
		t.Errorf("Expected seq 42, got %d", decodedPing.Sequence)
	}
}
