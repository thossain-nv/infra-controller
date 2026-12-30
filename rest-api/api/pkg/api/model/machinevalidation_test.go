// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

package model

import (
	"testing"
	"time"

	cutil "github.com/NVIDIA/infra-controller/rest-api/common/pkg/util"
	corev1 "github.com/NVIDIA/infra-controller/rest-api/proto/core/gen/v1"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const testValidPluginImage = "nvcr.io/nvidia/dcgm-plugin:1.0.0@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func TestAPIMachineValidationPluginCreateRequest_Validate(t *testing.T) {
	tests := []struct {
		desc      string
		req       APIMachineValidationPluginCreateRequest
		expectErr string
	}{
		{
			desc: "valid minimal container plugin",
			req: APIMachineValidationPluginCreateRequest{
				Image:      testValidPluginImage,
				Entrypoint: []string{"/usr/bin/plugin", "--check"},
			},
		},
		{
			desc: "valid localhost registry with port, adapter, parameters and full host access",
			req: APIMachineValidationPluginCreateRequest{
				Type:                   cutil.GetPtr("container"),
				ContainerPluginAdapter: cutil.GetPtr("DSXHealthValidation"),
				Image:                  "localhost:5000/dcgm-plugin@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
				Entrypoint:             []string{"/usr/bin/plugin"},
				ParametersJSON:         cutil.GetPtr(`{"level":3}`),
				Privileged:             cutil.GetPtr(true),
				HostAccessFull:         cutil.GetPtr(true),
			},
		},
		{
			desc: "invalid plugin type",
			req: APIMachineValidationPluginCreateRequest{
				Type:       cutil.GetPtr("binary"),
				Image:      testValidPluginImage,
				Entrypoint: []string{"/usr/bin/plugin"},
			},
			expectErr: "type: must be container",
		},
		{
			desc: "blank container plugin adapter",
			req: APIMachineValidationPluginCreateRequest{
				ContainerPluginAdapter: cutil.GetPtr("   "),
				Image:                  testValidPluginImage,
				Entrypoint:             []string{"/usr/bin/plugin"},
			},
			expectErr: "containerPluginAdapter: must not be empty",
		},
		{
			desc: "image missing sha256 digest",
			req: APIMachineValidationPluginCreateRequest{
				Image:      "nvcr.io/nvidia/dcgm-plugin:1.0.0",
				Entrypoint: []string{"/usr/bin/plugin"},
			},
			expectErr: "must include a SHA256 digest",
		},
		{
			desc: "image missing explicit registry hostname",
			req: APIMachineValidationPluginCreateRequest{
				Image:      "nvidia/dcgm-plugin@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
				Entrypoint: []string{"/usr/bin/plugin"},
			},
			expectErr: "must include an explicit registry hostname",
		},
		{
			desc: "image digest wrong length",
			req: APIMachineValidationPluginCreateRequest{
				Image:      "nvcr.io/nvidia/dcgm-plugin@sha256:0123456789abcdef",
				Entrypoint: []string{"/usr/bin/plugin"},
			},
			expectErr: "SHA256 digest must decode to 32 bytes",
		},
		{
			desc: "empty entrypoint",
			req: APIMachineValidationPluginCreateRequest{
				Image: testValidPluginImage,
			},
			expectErr: "entrypoint: " + validationErrorValueRequired,
		},
		{
			desc: "entrypoint contains empty element",
			req: APIMachineValidationPluginCreateRequest{
				Image:      testValidPluginImage,
				Entrypoint: []string{"/usr/bin/plugin", ""},
			},
			expectErr: "entrypoint: (1: " + validationErrorValueRequired + ".)",
		},
		{
			desc: "parametersJson is JSON array instead of object",
			req: APIMachineValidationPluginCreateRequest{
				Image:          testValidPluginImage,
				Entrypoint:     []string{"/usr/bin/plugin"},
				ParametersJSON: cutil.GetPtr(`[1,2,3]`),
			},
			expectErr: "parametersJson: must be a valid JSON object",
		},
		{
			desc: "parametersJson is literal null",
			req: APIMachineValidationPluginCreateRequest{
				Image:          testValidPluginImage,
				Entrypoint:     []string{"/usr/bin/plugin"},
				ParametersJSON: cutil.GetPtr(`null`),
			},
			expectErr: "parametersJson: must be a valid JSON object",
		},
		{
			desc: "hostAccessFull without privileged",
			req: APIMachineValidationPluginCreateRequest{
				Image:          testValidPluginImage,
				Entrypoint:     []string{"/usr/bin/plugin"},
				Privileged:     cutil.GetPtr(false),
				HostAccessFull: cutil.GetPtr(true),
			},
			expectErr: "hostAccessFull: full host access requires privileged plugin execution",
		},
	}

	for _, tc := range tests {
		t.Run(tc.desc, func(t *testing.T) {
			err := tc.req.Validate()
			if tc.expectErr == "" {
				require.NoError(t, err)
				return
			}
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.expectErr)
		})
	}
}

func TestAPIMachineValidationTestCreateRequest_Validate(t *testing.T) {
	siteID := uuid.NewString()
	validPlugin := &APIMachineValidationPluginCreateRequest{
		Image:      testValidPluginImage,
		Entrypoint: []string{"/usr/bin/plugin"},
	}

	tests := []struct {
		desc      string
		req       APIMachineValidationTestCreateRequest
		expectErr string
	}{
		{
			desc: "valid request with optional fields",
			req: APIMachineValidationTestCreateRequest{
				SiteID:             siteID,
				Name:               "dcgm-diag",
				Description:        cutil.GetPtr("DCGM diagnostic plugin"),
				Contexts:           []string{"OnDemand", "Discovery"},
				SupportedPlatforms: []string{"gb200"},
				CustomTags:         []string{"gpu"},
				Components:         []string{"GPU"},
				Timeout:            cutil.GetPtr(int64(3600)),
				IsReadOnly:         cutil.GetPtr(true),
				Plugin:             validPlugin,
			},
		},
		{
			desc: "invalid siteId",
			req: APIMachineValidationTestCreateRequest{
				SiteID: "not-a-uuid",
				Name:   "dcgm-diag",
				Plugin: validPlugin,
			},
			expectErr: "siteId",
		},
		{
			desc: "missing plugin",
			req: APIMachineValidationTestCreateRequest{
				SiteID: siteID,
				Name:   "dcgm-diag",
			},
			expectErr: "plugin: " + validationErrorValueRequired,
		},
		{
			desc: "timeout exceeds 24h ceiling",
			req: APIMachineValidationTestCreateRequest{
				SiteID:  siteID,
				Name:    "dcgm-diag",
				Timeout: cutil.GetPtr(int64(86401)),
				Plugin:  validPlugin,
			},
			expectErr: "timeout: must be between 1 and 86400 seconds",
		},
		{
			desc: "timeout non-positive",
			req: APIMachineValidationTestCreateRequest{
				SiteID:  siteID,
				Name:    "dcgm-diag",
				Timeout: cutil.GetPtr(int64(0)),
				Plugin:  validPlugin,
			},
			expectErr: "timeout: must be between 1 and 86400 seconds",
		},
	}

	for _, tc := range tests {
		t.Run(tc.desc, func(t *testing.T) {
			err := tc.req.Validate()
			if tc.expectErr == "" {
				require.NoError(t, err)
				return
			}
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.expectErr)
		})
	}
}

func TestAPIMachineValidationTestCreateRequest_ToProto(t *testing.T) {
	siteID := uuid.NewString()
	tests := []struct {
		desc             string
		req              APIMachineValidationTestCreateRequest
		expectedContexts []string
		expectedParams   string
	}{
		{
			desc: "defaults omitted contexts to OnDemand and plugin parameters to empty JSON object",
			req: APIMachineValidationTestCreateRequest{
				SiteID: siteID,
				Name:   "dcgm-diag",
				Plugin: &APIMachineValidationPluginCreateRequest{
					Image:      testValidPluginImage,
					Entrypoint: []string{"/usr/bin/plugin"},
				},
			},
			expectedContexts: []string{"OnDemand"},
			expectedParams:   "{}",
		},
		{
			desc: "preserves explicit contexts and plugin parameters",
			req: APIMachineValidationTestCreateRequest{
				SiteID:   siteID,
				Name:     "dcgm-diag",
				Contexts: []string{"Discovery"},
				Plugin: &APIMachineValidationPluginCreateRequest{
					Image:          testValidPluginImage,
					Entrypoint:     []string{"/usr/bin/plugin"},
					ParametersJSON: cutil.GetPtr(`{"mode":"quick"}`),
				},
			},
			expectedContexts: []string{"Discovery"},
			expectedParams:   `{"mode":"quick"}`,
		},
	}

	for _, tc := range tests {
		t.Run(tc.desc, func(t *testing.T) {
			protoReq := tc.req.ToProto()
			assert.Equal(t, tc.expectedContexts, protoReq.GetContexts())
			require.NotNil(t, protoReq.GetPlugin())
			assert.Equal(t, "container", protoReq.GetPlugin().GetType())
			assert.Equal(t, tc.expectedParams, protoReq.GetPlugin().GetParametersJson())
			assert.Empty(t, protoReq.GetCommand())
			assert.Empty(t, protoReq.GetArgs())
			assert.Nil(t, protoReq.IsEnabled)
		})
	}
}

func TestAPIMachineValidationTestUpdateRequest_Validate(t *testing.T) {
	siteID := uuid.NewString()
	tests := []struct {
		desc      string
		req       APIMachineValidationTestUpdateRequest
		expectErr bool
	}{
		{
			desc: "valid enable true",
			req: APIMachineValidationTestUpdateRequest{
				TestID:    "forge_dcgm",
				Version:   "V1-T100",
				SiteID:    siteID,
				IsEnabled: cutil.GetPtr(true),
			},
		},
		{
			desc: "valid disable false",
			req: APIMachineValidationTestUpdateRequest{
				TestID:    "forge_dcgm",
				Version:   "V1-T100",
				SiteID:    siteID,
				IsEnabled: cutil.GetPtr(false),
			},
		},
		{
			desc: "missing isEnabled",
			req: APIMachineValidationTestUpdateRequest{
				TestID:  "forge_dcgm",
				Version: "V1-T100",
				SiteID:  siteID,
			},
			expectErr: true,
		},
		{
			desc: "invalid siteId",
			req: APIMachineValidationTestUpdateRequest{
				TestID:    "forge_dcgm",
				Version:   "V1-T100",
				SiteID:    "invalid",
				IsEnabled: cutil.GetPtr(true),
			},
			expectErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.desc, func(t *testing.T) {
			err := tc.req.Validate()
			assert.Equal(t, tc.expectErr, err != nil)
		})
	}
}

func TestCompareMachineValidationVersion(t *testing.T) {
	tests := []struct {
		desc     string
		a        string
		b        string
		expected int
	}{
		{
			desc:     "numeric revision order puts V10 after V2",
			a:        "V2-T1700000000000000",
			b:        "V10-T1700000000000001",
			expected: -1,
		},
		{
			desc:     "same revision number falls back to timestamp suffix",
			a:        "V3-T1700000000000002",
			b:        "V3-T1700000000000001",
			expected: 1,
		},
		{
			desc:     "identical versions compare equal",
			a:        "V1-T100",
			b:        "V1-T100",
			expected: 0,
		},
	}

	for _, tc := range tests {
		t.Run(tc.desc, func(t *testing.T) {
			assert.Equal(t, tc.expected, CompareMachineValidationVersion(tc.a, tc.b))
		})
	}
}

func TestNewAPIMachineValidationResult(t *testing.T) {
	protoResult := &corev1.MachineValidationResult{
		ValidationId: &corev1.MachineValidationId{Value: "val-1"},
		TestId:       cutil.GetPtr("forge_dcgm"),
		Name:         "dcgm",
		StdOut:       "gpu ok",
		StdErr:       "warn",
		ExitCode:     0,
	}

	tests := []struct {
		desc          string
		proto         *corev1.MachineValidationResult
		includeOutput bool
		wantNil       bool
		wantStdOut    string
		wantStdErr    string
	}{
		{
			desc:    "nil input returns nil",
			proto:   nil,
			wantNil: true,
		},
		{
			desc:          "provider response includes stdout and stderr",
			proto:         protoResult,
			includeOutput: true,
			wantStdOut:    "gpu ok",
			wantStdErr:    "warn",
		},
		{
			desc:          "tenant response omits stdout and stderr",
			proto:         protoResult,
			includeOutput: false,
			wantStdOut:    "",
			wantStdErr:    "",
		},
	}

	for _, tc := range tests {
		t.Run(tc.desc, func(t *testing.T) {
			got := NewAPIMachineValidationResult(tc.proto, tc.includeOutput)
			if tc.wantNil {
				assert.Nil(t, got)
				return
			}
			require.NotNil(t, got)
			assert.Equal(t, tc.wantStdOut, got.StdOut)
			assert.Equal(t, tc.wantStdErr, got.StdErr)
		})
	}
}

func TestNewAPIMachineValidationRun(t *testing.T) {
	hb := time.Date(2026, 8, 3, 20, 2, 0, 0, time.UTC)
	tests := []struct {
		desc          string
		proto         *corev1.MachineValidationRun
		wantNil       bool
		wantHeartbeat *time.Time
	}{
		{
			desc:    "nil input returns nil",
			proto:   nil,
			wantNil: true,
		},
		{
			desc: "maps lastHeartbeatAt when present",
			proto: &corev1.MachineValidationRun{
				ValidationId:    &corev1.MachineValidationId{Value: "val-1"},
				MachineId:       &corev1.MachineId{Id: "m-1"},
				LastHeartbeatAt: timestamppb.New(hb),
			},
			wantHeartbeat: &hb,
		},
	}

	for _, tc := range tests {
		t.Run(tc.desc, func(t *testing.T) {
			got := NewAPIMachineValidationRun(tc.proto)
			if tc.wantNil {
				assert.Nil(t, got)
				return
			}
			require.NotNil(t, got)
			assert.Equal(t, tc.wantHeartbeat, got.LastHeartbeatAt)
		})
	}
}

func TestNewAPIMachineValidationRunItem(t *testing.T) {
	started := time.Date(2026, 8, 3, 20, 0, 0, 0, time.UTC)
	runItemID := uuid.NewString()
	validationID := uuid.NewString()
	attemptID := uuid.NewString()

	tests := []struct {
		desc    string
		proto   *corev1.MachineValidationRunItem
		wantNil bool
	}{
		{
			desc:    "nil input returns nil",
			proto:   nil,
			wantNil: true,
		},
		{
			desc: "maps plugin and execution fields",
			proto: &corev1.MachineValidationRunItem{
				RunItemId:              &corev1.UUID{Value: runItemID},
				ValidationId:           &corev1.MachineValidationId{Value: validationID},
				TestId:                 "forge_dcgm",
				TestVersion:            cutil.GetPtr("V1-T100"),
				DisplayName:            "dcgm",
				Context:                "OnDemand",
				Component:              cutil.GetPtr("GPU"),
				State:                  "Running",
				OrderIndex:             1,
				Attempt:                1,
				MaxAttempts:            2,
				Timeout:                durationpb.New(300 * time.Second),
				StartedAt:              timestamppb.New(started),
				CurrentAttemptId:       &corev1.UUID{Value: attemptID},
				PluginFullHostApproved: true,
				Plugin: &corev1.MachineValidationPlugin{
					Type:           "container",
					Image:          testValidPluginImage,
					ParametersJson: "{}",
					Privileged:     true,
					HostAccessFull: true,
				},
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.desc, func(t *testing.T) {
			got := NewAPIMachineValidationRunItem(tc.proto)
			if tc.wantNil {
				assert.Nil(t, got)
				return
			}
			require.NotNil(t, got)
			assert.Equal(t, runItemID, got.RunItemID)
			assert.Equal(t, validationID, got.ValidationID)
			assert.Equal(t, MachineValidationExecutionRunning, got.State)
			require.NotNil(t, got.TimeoutSecs)
			assert.Equal(t, int64(300), *got.TimeoutSecs)
			require.NotNil(t, got.CurrentAttemptID)
			assert.Equal(t, attemptID, *got.CurrentAttemptID)
			require.NotNil(t, got.Plugin)
			assert.NotNil(t, got.Plugin.Entrypoint)
			assert.Empty(t, got.Plugin.Entrypoint)
			assert.True(t, got.PluginFullHostApproved)
		})
	}
}

func TestNewAPIMachineValidationAttempt(t *testing.T) {
	attemptID := uuid.NewString()
	runItemID := uuid.NewString()
	exitCode := int32(1)

	tests := []struct {
		desc    string
		proto   *corev1.MachineValidationAttempt
		wantNil bool
	}{
		{
			desc:    "nil input returns nil",
			proto:   nil,
			wantNil: true,
		},
		{
			desc: "maps attempt fields",
			proto: &corev1.MachineValidationAttempt{
				AttemptId:             &corev1.UUID{Value: attemptID},
				RunItemId:             &corev1.UUID{Value: runItemID},
				AttemptNumber:         1,
				State:                 "Failed",
				ExitCode:              &exitCode,
				FailureClassification: cutil.GetPtr("PluginReportedError"),
				StdoutSummary:         cutil.GetPtr("summary out"),
				StderrSummary:         cutil.GetPtr("summary err"),
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.desc, func(t *testing.T) {
			got := NewAPIMachineValidationAttempt(tc.proto)
			if tc.wantNil {
				assert.Nil(t, got)
				return
			}
			require.NotNil(t, got)
			assert.Equal(t, attemptID, got.AttemptID)
			assert.Equal(t, runItemID, got.RunItemID)
			assert.Equal(t, MachineValidationExecutionFailed, got.State)
			require.NotNil(t, got.ExitCode)
			assert.Equal(t, int32(1), *got.ExitCode)
			require.NotNil(t, got.FailureClassification)
			assert.Equal(t, "PluginReportedError", *got.FailureClassification)
		})
	}
}

func TestAPIMachineValidationRunsGetAllRequest_Validate(t *testing.T) {
	validSiteID := uuid.NewString()

	tests := []struct {
		desc      string
		req       APIMachineValidationRunsGetAllRequest
		expectErr string
	}{
		{
			desc: "valid site-wide request without optional filters",
			req: APIMachineValidationRunsGetAllRequest{
				SiteID: validSiteID,
			},
		},
		{
			desc: "valid request with machineId, state and context filters",
			req: APIMachineValidationRunsGetAllRequest{
				SiteID:     validSiteID,
				MachineIDs: []string{"fm100htes3rn1npvbtm5qd57dkilaag7ljugl1llmm7rfuq1ov50i0rpl30"},
				States:     []string{string(MachineValidationInProgress), string(MachineValidationFailed)},
				Contexts:   []string{"OnDemand", "Discovery"},
			},
		},
		{
			desc:      "missing siteId rejected",
			req:       APIMachineValidationRunsGetAllRequest{},
			expectErr: "siteId: " + validationErrorValueRequired,
		},
		{
			desc: "invalid siteId UUID rejected",
			req: APIMachineValidationRunsGetAllRequest{
				SiteID: "not-a-uuid",
			},
			expectErr: "siteId: " + validationErrorInvalidUUID,
		},
		{
			desc: "blank machineId entry rejected",
			req: APIMachineValidationRunsGetAllRequest{
				SiteID:     validSiteID,
				MachineIDs: []string{"   "},
			},
			expectErr: "machineId:",
		},
		{
			desc: "unsupported state rejected",
			req: APIMachineValidationRunsGetAllRequest{
				SiteID: validSiteID,
				States: []string{"UnknownState"},
			},
			expectErr: "state:",
		},
		{
			desc: "blank context entry rejected",
			req: APIMachineValidationRunsGetAllRequest{
				SiteID:   validSiteID,
				Contexts: []string{"\t"},
			},
			expectErr: "context:",
		},
	}

	for _, tc := range tests {
		t.Run(tc.desc, func(t *testing.T) {
			err := tc.req.Validate()
			if tc.expectErr == "" {
				require.NoError(t, err)
				protoReq := tc.req.ToProto()
				require.NotNil(t, protoReq)
				assert.Nil(t, protoReq.GetMachineId())
				assert.True(t, protoReq.GetIncludeHistory())
				return
			}
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.expectErr)
		})
	}
}
