// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package yanggrpcreceiver

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/collector/consumer/consumertest"
	"go.opentelemetry.io/collector/pdata/pmetric"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"github.com/open-telemetry/opentelemetry-collector-contrib/receiver/yanggrpcreceiver/internal"
	pb "github.com/open-telemetry/opentelemetry-collector-contrib/receiver/yanggrpcreceiver/internal/proto/generated/proto"
)

func TestMdtDialout_BasicFlow(t *testing.T) {
	// Create test receiver and gRPC service
	config := createValidTestConfig()
	consumer := &consumertest.MetricsSink{}
	settings := createTestSettings()

	receiver := createMetricsReceiver(t.Context(), settings, config, consumer)

	yangParser := internal.NewYANGParser(settings.Logger)
	yangParser.LoadBuiltinModules()

	service := &grpcService{
		receiver:   receiver.(*yangReceiver),
		yangParser: yangParser,
	}

	// Simple test - just verify the service exists and methods are callable
	assert.NotNil(t, service)
	assert.NotNil(t, service.receiver)
	assert.NotNil(t, service.yangParser)
}

func TestProcessTelemetryData_ErrorHandling(t *testing.T) {
	// Create test receiver and gRPC service
	config := createValidTestConfig()
	consumer := &consumertest.MetricsSink{}
	settings := createTestSettings()

	receiver := createMetricsReceiver(t.Context(), settings, config, consumer)

	yangParser := internal.NewYANGParser(settings.Logger)
	yangParser.LoadBuiltinModules()

	service := &grpcService{
		receiver:   receiver.(*yangReceiver),
		yangParser: yangParser,
	}

	// Test with empty message (no data)
	emptyMsg := &pb.MdtDialoutArgs{
		ReqId: 12345,
		Data:  []byte{}, // Empty data
	}
	err := service.processTelemetryData(t.Context(), emptyMsg)
	assert.NoError(t, err)

	// Test with invalid protobuf data
	invalidMsg := &pb.MdtDialoutArgs{
		ReqId: 12345,
		Data:  []byte("invalid protobuf data"),
	}
	err = service.processTelemetryData(t.Context(), invalidMsg)
	assert.Error(t, err)
	assert.Equal(t, codes.InvalidArgument, status.Code(err))
	assert.Contains(t, err.Error(), "invalid telemetry payload")

	// Test with valid telemetry data (simple case)
	validTelemetry := &pb.Telemetry{
		NodeId:       &pb.Telemetry_NodeIdStr{NodeIdStr: "test-node"},
		EncodingPath: "simple:test",
		MsgTimestamp: 1234567890,
	}
	validData, err := proto.Marshal(validTelemetry)
	require.NoError(t, err)

	validMsg := &pb.MdtDialoutArgs{
		ReqId: 12345,
		Data:  validData,
	}
	err = service.processTelemetryData(t.Context(), validMsg)
	assert.NoError(t, err)
}

func TestConvertToOTELMetrics(t *testing.T) {
	config := createValidTestConfig()
	consumer := &consumertest.MetricsSink{}
	settings := createTestSettings()

	receiver := createMetricsReceiver(t.Context(), settings, config, consumer)

	yangParser := internal.NewYANGParser(settings.Logger)
	yangParser.LoadBuiltinModules()

	// Don't initialize RFC parser to avoid nil pointer issues
	service := &grpcService{
		receiver:   receiver.(*yangReceiver),
		yangParser: yangParser,
		// rfcYangParser is nil, which is handled in the code
	}

	// Test with minimal valid telemetry data to avoid complex YANG processing
	telemetry := &pb.Telemetry{
		NodeId: &pb.Telemetry_NodeIdStr{
			NodeIdStr: "test-node",
		},
		Subscription: &pb.Telemetry_SubscriptionIdStr{
			SubscriptionIdStr: "test-subscription",
		},
		EncodingPath: "simple:path",
		MsgTimestamp: 1234567890,
		// Empty DataGpbkv to avoid complex field processing
		DataGpbkv: []*pb.TelemetryField{},
	}

	metrics, err := service.convertToOTELMetrics(telemetry, time.Unix(1, 0))
	require.NoError(t, err)
	assert.NotNil(t, metrics)
	assert.Equal(t, 1, metrics.ResourceMetrics().Len())

	resourceMetrics := metrics.ResourceMetrics().At(0)
	resource := resourceMetrics.Resource()
	attrs := resource.Attributes()

	nodeID, exists := attrs.Get("cisco.node_id")
	assert.True(t, exists)
	assert.Equal(t, "test-node", nodeID.Str())
}

func TestConvertToOTELMetricsEmitsCompactGPBDiagnostic(t *testing.T) {
	config := createValidTestConfig()
	consumer := &consumertest.MetricsSink{}
	settings := createTestSettings()

	receiver := createMetricsReceiver(t.Context(), settings, config, consumer)
	service := &grpcService{
		receiver:   receiver.(*yangReceiver),
		yangParser: internal.NewYANGParser(),
	}

	metrics, err := service.convertToOTELMetrics(&pb.Telemetry{
		NodeId:       &pb.Telemetry_NodeIdStr{NodeIdStr: "xr-1"},
		EncodingPath: "Cisco-IOS-XR-fib-common-oper:fib/nodes/node/protocols/protocol/vrfs/vrf/summary",
		MsgTimestamp: 1234567890,
		DataGpb: &pb.TelemetryGPBTable{Row: []*pb.TelemetryRowGPB{
			{Timestamp: 1234567890, Content: []byte{0x01}},
			{Timestamp: 1234567891, Content: []byte{0x02}},
		}},
	}, time.Unix(1, 0))
	require.NoError(t, err)

	require.Equal(t, 1, metrics.ResourceMetrics().Len())
	sm := metrics.ResourceMetrics().At(0).ScopeMetrics().At(0)
	require.Equal(t, 1, sm.Metrics().Len())
	metric := sm.Metrics().At(0)
	assert.Equal(t, "cisco.yang_grpc.compact_gpb_payloads", metric.Name())
	dp := metric.Gauge().DataPoints().At(0)
	assert.Equal(t, pmetric.NumberDataPointValueTypeInt, dp.ValueType())
	assert.Equal(t, int64(2), dp.IntValue())
	attrs := metric.Gauge().DataPoints().At(0).Attributes()
	assert.Equal(t, "xr-1", attrs.AsRaw()["node_id"])
	assert.Equal(t, "Cisco-IOS-XR-fib-common-oper:fib/nodes/node/protocols/protocol/vrfs/vrf/summary", attrs.AsRaw()["encoding_path"])
}
