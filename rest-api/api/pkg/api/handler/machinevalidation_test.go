// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

package handler

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/NVIDIA/infra-controller/rest-api/api/pkg/api/handler/util/common"
	"github.com/NVIDIA/infra-controller/rest-api/api/pkg/api/model"
	sc "github.com/NVIDIA/infra-controller/rest-api/api/pkg/client/site"
	authz "github.com/NVIDIA/infra-controller/rest-api/auth/pkg/authorization"
	"github.com/NVIDIA/infra-controller/rest-api/common/pkg/grpcproxy"
	cdbm "github.com/NVIDIA/infra-controller/rest-api/db/pkg/db/model"
	corev1 "github.com/NVIDIA/infra-controller/rest-api/proto/core/gen/v1"
	swe "github.com/NVIDIA/infra-controller/rest-api/site-workflow/pkg/error"
	"github.com/google/uuid"
	"github.com/labstack/echo/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"go.temporal.io/api/enums/v1"
	tmocks "go.temporal.io/sdk/mocks"
	tp "go.temporal.io/sdk/temporal"
	"go.temporal.io/sdk/testsuite"
	"go.temporal.io/sdk/workflow"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

func newMockCoreProxyResponseClient(t *testing.T, expectedMethod string, buildResp func() proto.Message) *tmocks.Client {
	t.Helper()

	workflowRun := &tmocks.WorkflowRun{}
	workflowRun.Mock.On("Get", mock.Anything, mock.Anything).Run(func(args mock.Arguments) {
		msg := buildResp()
		if msg == nil {
			return
		}
		out := args.Get(1).(*grpcproxy.Response)
		raw, err := protojson.Marshal(msg)
		require.NoError(t, err)
		out.ResponseJSON = raw
	}).Return(nil)

	scpClient := &tmocks.Client{}
	scpClient.Mock.On(
		"ExecuteWorkflow",
		mock.Anything,
		mock.AnythingOfType("internal.StartWorkflowOptions"),
		grpcproxy.Core.WorkflowName,
		mock.MatchedBy(func(req grpcproxy.Request) bool {
			return req.FullMethod == expectedMethod
		}),
	).Return(workflowRun, nil)

	return scpClient
}

func newMockCoreProxyTimeoutClient(expectedMethod string) *tmocks.Client {
	timeoutWorkflowRun := &tmocks.WorkflowRun{}
	timeoutWorkflowRun.Mock.On("Get", mock.Anything, mock.Anything).Return(
		tp.NewTimeoutError(enums.TIMEOUT_TYPE_UNSPECIFIED, nil, nil),
	)

	scpClient := &tmocks.Client{}
	scpClient.Mock.On(
		"ExecuteWorkflow",
		mock.Anything,
		mock.AnythingOfType("internal.StartWorkflowOptions"),
		grpcproxy.Core.WorkflowName,
		mock.MatchedBy(func(req grpcproxy.Request) bool {
			return req.FullMethod == expectedMethod
		}),
	).Return(timeoutWorkflowRun, nil)

	return scpClient
}

func TestLegacyGetAllMachineValidationTestHandler(t *testing.T) {
	ctx := context.Background()
	dbSession := testMachineInitDB(t)
	defer dbSession.Close()

	common.TestSetupSchema(t, dbSession)

	ipOrg1 := "test-ip-org-1"
	pvu := testMachineBuildUser(t, dbSession, uuid.NewString(), []string{ipOrg1}, []string{authz.ProviderAdminRole})
	ip := testMachineBuildInfrastructureProvider(t, dbSession, ipOrg1, "infra-provider-1")
	require.NotNil(t, ip)
	site := testMachineBuildSite(t, dbSession, ip, "test-site-1", cdbm.SiteStatusRegistered)
	require.NotNil(t, site)

	cfg := common.GetTestConfig()
	ctx = common.TestCommonTraceProviderSetup(t, ctx)

	var workflowResponse []*corev1.MachineValidationTest
	for i := 0; i < 20; i++ {
		workflowResponse = append(workflowResponse, &corev1.MachineValidationTest{
			TestId:  fmt.Sprintf("test-id-%d", i),
			Version: "version-1",
		})
	}

	tcfg, _ := cfg.GetTemporalConfig()
	scp := sc.NewClientPool(tcfg)

	scpClient := newMockCoreProxyResponseClient(t, corev1.Forge_GetMachineValidationTests_FullMethodName, func() proto.Message {
		return &corev1.MachineValidationTestsGetResponse{Tests: workflowResponse}
	})
	scpClientWithTimeout := newMockCoreProxyTimeoutClient(corev1.Forge_GetMachineValidationTests_FullMethodName)

	tests := []struct {
		name           string
		reqOrgName     string
		user           *cdbm.User
		expectedErr    bool
		expectedStatus int
		scpClient      *tmocks.Client
	}{
		{
			name:           "error when user not found in request context",
			reqOrgName:     ipOrg1,
			user:           nil,
			expectedErr:    true,
			expectedStatus: http.StatusInternalServerError,
			scpClient:      scpClient,
		},
		{
			name:           "error when user not found in org",
			reqOrgName:     "SomeOrg",
			user:           pvu,
			expectedErr:    true,
			expectedStatus: http.StatusForbidden,
			scpClient:      scpClient,
		},
		{
			name:           "error when proxy workflow times out",
			reqOrgName:     ipOrg1,
			user:           pvu,
			expectedErr:    true,
			expectedStatus: http.StatusGatewayTimeout,
			scpClient:      scpClientWithTimeout,
		},
		{
			name:           "no error",
			reqOrgName:     ipOrg1,
			user:           pvu,
			expectedErr:    false,
			expectedStatus: http.StatusOK,
			scpClient:      scpClient,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			scp.IDClientMap[site.ID.String()] = tc.scpClient
			e := echo.New()
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
			rec := httptest.NewRecorder()

			ec := e.NewContext(req, rec)
			ec.SetParamNames("orgName", "siteID")
			ec.SetParamValues(tc.reqOrgName, site.ID.String())
			if tc.user != nil {
				ec.Set("user", tc.user)
			}
			ec.SetRequest(ec.Request().WithContext(ctx))

			cosh := NewLegacyGetAllMachineValidationTestHandler(dbSession, scp)
			require.NoError(t, cosh.Handle(ec))
			assert.Equal(t, tc.expectedErr, rec.Code != http.StatusOK)
			assert.Equal(t, tc.expectedStatus, rec.Code)
			if !tc.expectedErr {
				var apiResponse []*model.APIMachineValidationTest
				require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &apiResponse))
				assert.Len(t, apiResponse, len(workflowResponse))
				for i, expected := range workflowResponse {
					assert.Equal(t, expected.TestId, apiResponse[i].TestID)
					assert.Equal(t, expected.Version, apiResponse[i].Version)
				}
			}
		})
	}
}

func TestLegacyGetMachineValidationTestHandler(t *testing.T) {
	ctx := context.Background()
	dbSession := testMachineInitDB(t)
	defer dbSession.Close()

	common.TestSetupSchema(t, dbSession)

	ipOrg1 := "test-ip-org-1"
	pvu := testMachineBuildUser(t, dbSession, uuid.NewString(), []string{ipOrg1}, []string{authz.ProviderAdminRole})
	ip := testMachineBuildInfrastructureProvider(t, dbSession, ipOrg1, "infra-provider-1")
	require.NotNil(t, ip)
	site := testMachineBuildSite(t, dbSession, ip, "test-site-1", cdbm.SiteStatusRegistered)
	require.NotNil(t, site)

	cfg := common.GetTestConfig()
	ctx = common.TestCommonTraceProviderSetup(t, ctx)

	tcfg, _ := cfg.GetTemporalConfig()
	scp := sc.NewClientPool(tcfg)

	testID := "test-id-1"
	testVersion := "test-version-3"

	scpClient := newMockCoreProxyResponseClient(t, corev1.Forge_GetMachineValidationTests_FullMethodName, func() proto.Message {
		return &corev1.MachineValidationTestsGetResponse{
			Tests: []*corev1.MachineValidationTest{
				{
					TestId:  testID,
					Version: testVersion,
				},
			},
		}
	})
	scpEmptyClient := newMockCoreProxyResponseClient(t, corev1.Forge_GetMachineValidationTests_FullMethodName, func() proto.Message {
		return &corev1.MachineValidationTestsGetResponse{}
	})
	scpClientWithTimeout := newMockCoreProxyTimeoutClient(corev1.Forge_GetMachineValidationTests_FullMethodName)

	tests := []struct {
		name           string
		reqOrgName     string
		user           *cdbm.User
		expectedErr    bool
		expectedStatus int
		scpClient      *tmocks.Client
	}{
		{
			name:           "error when user not found in request context",
			reqOrgName:     ipOrg1,
			user:           nil,
			expectedErr:    true,
			expectedStatus: http.StatusInternalServerError,
			scpClient:      scpClient,
		},
		{
			name:           "error when user not found in org",
			reqOrgName:     "SomeOrg",
			user:           pvu,
			expectedErr:    true,
			expectedStatus: http.StatusForbidden,
			scpClient:      scpClient,
		},
		{
			name:           "error when proxy workflow times out",
			reqOrgName:     ipOrg1,
			user:           pvu,
			expectedErr:    true,
			expectedStatus: http.StatusGatewayTimeout,
			scpClient:      scpClientWithTimeout,
		},
		{
			name:           "returns 404 when revision not found",
			reqOrgName:     ipOrg1,
			user:           pvu,
			expectedErr:    true,
			expectedStatus: http.StatusNotFound,
			scpClient:      scpEmptyClient,
		},
		{
			name:           "no error",
			reqOrgName:     ipOrg1,
			user:           pvu,
			expectedErr:    false,
			expectedStatus: http.StatusOK,
			scpClient:      scpClient,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			scp.IDClientMap[site.ID.String()] = tc.scpClient
			e := echo.New()
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
			rec := httptest.NewRecorder()

			ec := e.NewContext(req, rec)
			ec.SetParamNames("orgName", "siteID", "id", "version")
			ec.SetParamValues(tc.reqOrgName, site.ID.String(), testID, testVersion)
			if tc.user != nil {
				ec.Set("user", tc.user)
			}
			ec.SetRequest(ec.Request().WithContext(ctx))

			cosh := NewLegacyGetMachineValidationTestHandler(dbSession, scp)
			require.NoError(t, cosh.Handle(ec))
			assert.Equal(t, tc.expectedErr, rec.Code != http.StatusOK)
			assert.Equal(t, tc.expectedStatus, rec.Code)
			if !tc.expectedErr {
				var apiResponse *model.APIMachineValidationTest
				require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &apiResponse))
				assert.Equal(t, testID, apiResponse.TestID)
				assert.Equal(t, testVersion, apiResponse.Version)
			}
		})
	}
}

func TestGetMachineValidationResultsHandler(t *testing.T) {
	ctx := context.Background()
	dbSession := testMachineInitDB(t)
	defer dbSession.Close()

	common.TestSetupSchema(t, dbSession)

	ipOrg1 := "test-ip-org-1"
	pvu := testMachineBuildUser(t, dbSession, uuid.NewString(), []string{ipOrg1}, []string{authz.ProviderAdminRole})
	ip := testMachineBuildInfrastructureProvider(t, dbSession, ipOrg1, "infra-provider-1")
	require.NotNil(t, ip)

	site := testMachineBuildSite(t, dbSession, ip, "test-site-1", cdbm.SiteStatusRegistered)
	require.NotNil(t, site)
	machine := testMachineBuildMachine(t, dbSession, ip.ID, site.ID, nil, nil, false, false, cdbm.MachineStatusReady)

	otherIP := testMachineBuildInfrastructureProvider(t, dbSession, "test-ip-org-2", "infra-provider-2")
	otherSite := testMachineBuildSite(t, dbSession, otherIP, "test-site-2", cdbm.SiteStatusRegistered)
	otherMachine := testMachineBuildMachine(t, dbSession, otherIP.ID, otherSite.ID, nil, nil, false, false, cdbm.MachineStatusReady)

	cfg := common.GetTestConfig()
	ctx = common.TestCommonTraceProviderSetup(t, ctx)

	var workflowResponse []*corev1.MachineValidationResult
	for i := 0; i < 20; i++ {
		workflowResponse = append(workflowResponse, &corev1.MachineValidationResult{
			Name: fmt.Sprintf("test-result-%d", i),
		})
	}

	tcfg, _ := cfg.GetTemporalConfig()
	scp := sc.NewClientPool(tcfg)

	scpClient := newMockCoreProxyResponseClient(t, corev1.Forge_GetMachineValidationResults_FullMethodName, func() proto.Message {
		return &corev1.MachineValidationResultList{Results: workflowResponse}
	})
	scpClientWithTimeout := newMockCoreProxyTimeoutClient(corev1.Forge_GetMachineValidationResults_FullMethodName)

	tests := []struct {
		name           string
		reqOrgName     string
		machineID      string
		siteID         string
		legacyRoute    bool
		user           *cdbm.User
		expectedErr    bool
		expectedStatus int
		scpClient      *tmocks.Client
		emptyResponse  bool
	}{
		{
			name:           "error when user not found in request context",
			reqOrgName:     ipOrg1,
			machineID:      machine.ID,
			user:           nil,
			expectedErr:    true,
			expectedStatus: http.StatusInternalServerError,
			scpClient:      scpClient,
		},
		{
			name:           "error when user not found in org",
			reqOrgName:     "SomeOrg",
			machineID:      machine.ID,
			user:           pvu,
			expectedErr:    true,
			expectedStatus: http.StatusForbidden,
			scpClient:      scpClient,
		},
		{
			name:           "error when machine is not found",
			reqOrgName:     ipOrg1,
			machineID:      uuid.NewString(),
			user:           pvu,
			expectedErr:    true,
			expectedStatus: http.StatusNotFound,
			scpClient:      scpClient,
		},
		{
			name:           "error when machine belongs to another provider",
			reqOrgName:     ipOrg1,
			machineID:      otherMachine.ID,
			user:           pvu,
			expectedErr:    true,
			expectedStatus: http.StatusNotFound,
			scpClient:      scpClient,
		},
		{
			name:           "error when legacy site belongs to another provider",
			reqOrgName:     ipOrg1,
			machineID:      uuid.NewString(),
			siteID:         otherSite.ID.String(),
			legacyRoute:    true,
			user:           pvu,
			expectedErr:    true,
			expectedStatus: http.StatusBadRequest,
			scpClient:      scpClient,
		},
		{
			name:           "error when proxy workflow times out",
			reqOrgName:     ipOrg1,
			machineID:      machine.ID,
			user:           pvu,
			expectedErr:    true,
			expectedStatus: http.StatusGatewayTimeout,
			scpClient:      scpClientWithTimeout,
		},
		{
			name:           "no error for machine route",
			reqOrgName:     ipOrg1,
			machineID:      machine.ID,
			user:           pvu,
			expectedErr:    false,
			expectedStatus: http.StatusOK,
			scpClient:      scpClient,
		},
		{
			name:           "no error for legacy route without central machine record",
			reqOrgName:     ipOrg1,
			machineID:      uuid.NewString(),
			siteID:         site.ID.String(),
			legacyRoute:    true,
			user:           pvu,
			expectedErr:    false,
			expectedStatus: http.StatusOK,
			scpClient:      scpClient,
		},
		{
			name:           "empty response is an array for machine route",
			reqOrgName:     ipOrg1,
			machineID:      machine.ID,
			user:           pvu,
			expectedErr:    false,
			expectedStatus: http.StatusOK,
			scpClient:      scpClient,
			emptyResponse:  true,
		},
		{
			name:           "empty response is an array for legacy route",
			reqOrgName:     ipOrg1,
			machineID:      uuid.NewString(),
			siteID:         site.ID.String(),
			legacyRoute:    true,
			user:           pvu,
			expectedErr:    false,
			expectedStatus: http.StatusOK,
			scpClient:      scpClient,
			emptyResponse:  true,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if tc.emptyResponse {
				previousResponse := workflowResponse
				workflowResponse = nil
				defer func() { workflowResponse = previousResponse }()
			}
			scp.IDClientMap[site.ID.String()] = tc.scpClient
			e := echo.New()
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
			rec := httptest.NewRecorder()

			ec := e.NewContext(req, rec)
			if tc.legacyRoute {
				ec.SetParamNames("orgName", "siteID", "machineID")
				ec.SetParamValues(tc.reqOrgName, tc.siteID, tc.machineID)
			} else {
				ec.SetParamNames("orgName", "id")
				ec.SetParamValues(tc.reqOrgName, tc.machineID)
			}
			if tc.user != nil {
				ec.Set("user", tc.user)
			}
			ec.SetRequest(ec.Request().WithContext(ctx))

			cosh := NewGetMachineValidationResultsHandler(dbSession, scp)
			require.NoError(t, cosh.Handle(ec))
			assert.Equal(t, tc.expectedErr, rec.Code != http.StatusOK)
			assert.Equal(t, tc.expectedStatus, rec.Code)
			if !tc.expectedErr {
				if tc.emptyResponse {
					assert.JSONEq(t, "[]", rec.Body.String())
				}
				var apiResponse []*model.APIMachineValidationResult
				require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &apiResponse))
				assert.Len(t, apiResponse, len(workflowResponse))
				for i, expected := range workflowResponse {
					assert.Equal(t, expected.Name, apiResponse[i].Name)
				}
			}
		})
	}
}

func TestGetAllMachineValidationRunHandler(t *testing.T) {
	ctx := context.Background()
	dbSession := testMachineInitDB(t)
	defer dbSession.Close()

	common.TestSetupSchema(t, dbSession)

	ipOrg1 := "test-ip-org-1"
	pvu := testMachineBuildUser(t, dbSession, uuid.NewString(), []string{ipOrg1}, []string{authz.ProviderAdminRole})
	ip := testMachineBuildInfrastructureProvider(t, dbSession, ipOrg1, "infra-provider-1")
	require.NotNil(t, ip)

	site := testMachineBuildSite(t, dbSession, ip, "test-site-1", cdbm.SiteStatusRegistered)
	require.NotNil(t, site)
	machine := testMachineBuildMachine(t, dbSession, ip.ID, site.ID, nil, nil, false, false, cdbm.MachineStatusReady)

	otherIP := testMachineBuildInfrastructureProvider(t, dbSession, "test-ip-org-2", "infra-provider-2")
	otherSite := testMachineBuildSite(t, dbSession, otherIP, "test-site-2", cdbm.SiteStatusRegistered)
	otherMachine := testMachineBuildMachine(t, dbSession, otherIP.ID, otherSite.ID, nil, nil, false, false, cdbm.MachineStatusReady)

	cfg := common.GetTestConfig()
	ctx = common.TestCommonTraceProviderSetup(t, ctx)

	var workflowResponse []*corev1.MachineValidationRun
	for i := 0; i < 20; i++ {
		workflowResponse = append(workflowResponse, &corev1.MachineValidationRun{
			Name: fmt.Sprintf("test-run-%d", i),
		})
	}

	tcfg, _ := cfg.GetTemporalConfig()
	scp := sc.NewClientPool(tcfg)

	scpClient := newMockCoreProxyResponseClient(t, corev1.Forge_GetMachineValidationRuns_FullMethodName, func() proto.Message {
		return &corev1.MachineValidationRunList{Runs: workflowResponse}
	})
	scpClientWithTimeout := newMockCoreProxyTimeoutClient(corev1.Forge_GetMachineValidationRuns_FullMethodName)

	tests := []struct {
		name           string
		reqOrgName     string
		machineID      string
		siteID         string
		legacyRoute    bool
		user           *cdbm.User
		expectedErr    bool
		expectedStatus int
		scpClient      *tmocks.Client
		emptyResponse  bool
	}{
		{
			name:           "error when user not found in request context",
			reqOrgName:     ipOrg1,
			machineID:      machine.ID,
			user:           nil,
			expectedErr:    true,
			expectedStatus: http.StatusInternalServerError,
			scpClient:      scpClient,
		},
		{
			name:           "error when user not found in org",
			reqOrgName:     "SomeOrg",
			machineID:      machine.ID,
			user:           pvu,
			expectedErr:    true,
			expectedStatus: http.StatusForbidden,
			scpClient:      scpClient,
		},
		{
			name:           "error when machine is not found",
			reqOrgName:     ipOrg1,
			machineID:      uuid.NewString(),
			user:           pvu,
			expectedErr:    true,
			expectedStatus: http.StatusNotFound,
			scpClient:      scpClient,
		},
		{
			name:           "error when machine belongs to another provider",
			reqOrgName:     ipOrg1,
			machineID:      otherMachine.ID,
			user:           pvu,
			expectedErr:    true,
			expectedStatus: http.StatusNotFound,
			scpClient:      scpClient,
		},
		{
			name:           "error when legacy site belongs to another provider",
			reqOrgName:     ipOrg1,
			machineID:      uuid.NewString(),
			siteID:         otherSite.ID.String(),
			legacyRoute:    true,
			user:           pvu,
			expectedErr:    true,
			expectedStatus: http.StatusBadRequest,
			scpClient:      scpClient,
		},
		{
			name:           "error when proxy workflow times out",
			reqOrgName:     ipOrg1,
			machineID:      machine.ID,
			user:           pvu,
			expectedErr:    true,
			expectedStatus: http.StatusGatewayTimeout,
			scpClient:      scpClientWithTimeout,
		},
		{
			name:           "no error for machine route",
			reqOrgName:     ipOrg1,
			machineID:      machine.ID,
			user:           pvu,
			expectedErr:    false,
			expectedStatus: http.StatusOK,
			scpClient:      scpClient,
		},
		{
			name:           "no error for legacy route without central machine record",
			reqOrgName:     ipOrg1,
			machineID:      uuid.NewString(),
			siteID:         site.ID.String(),
			legacyRoute:    true,
			user:           pvu,
			expectedErr:    false,
			expectedStatus: http.StatusOK,
			scpClient:      scpClient,
		},
		{
			name:           "empty response is an array for machine route",
			reqOrgName:     ipOrg1,
			machineID:      machine.ID,
			user:           pvu,
			expectedErr:    false,
			expectedStatus: http.StatusOK,
			scpClient:      scpClient,
			emptyResponse:  true,
		},
		{
			name:           "empty response is an array for legacy route",
			reqOrgName:     ipOrg1,
			machineID:      uuid.NewString(),
			siteID:         site.ID.String(),
			legacyRoute:    true,
			user:           pvu,
			expectedErr:    false,
			expectedStatus: http.StatusOK,
			scpClient:      scpClient,
			emptyResponse:  true,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if tc.emptyResponse {
				previousResponse := workflowResponse
				workflowResponse = nil
				defer func() { workflowResponse = previousResponse }()
			}
			scp.IDClientMap[site.ID.String()] = tc.scpClient
			e := echo.New()
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
			rec := httptest.NewRecorder()

			ec := e.NewContext(req, rec)
			if tc.legacyRoute {
				ec.SetParamNames("orgName", "siteID", "machineID")
				ec.SetParamValues(tc.reqOrgName, tc.siteID, tc.machineID)
			} else {
				ec.SetParamNames("orgName", "id")
				ec.SetParamValues(tc.reqOrgName, tc.machineID)
			}
			if tc.user != nil {
				ec.Set("user", tc.user)
			}
			ec.SetRequest(ec.Request().WithContext(ctx))

			cosh := NewGetAllMachineValidationRunHandler(dbSession, scp)
			require.NoError(t, cosh.Handle(ec))
			assert.Equal(t, tc.expectedErr, rec.Code != http.StatusOK)
			assert.Equal(t, tc.expectedStatus, rec.Code)
			if !tc.expectedErr {
				if tc.emptyResponse {
					assert.JSONEq(t, "[]", rec.Body.String())
				}
				var apiResponse []*model.APIMachineValidationRun
				require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &apiResponse))
				assert.Len(t, apiResponse, len(workflowResponse))
				for i, expected := range workflowResponse {
					assert.Equal(t, expected.Name, apiResponse[i].Name)
				}
			}
		})
	}
}

func TestGetAllMachineValidationExternalConfigHandler(t *testing.T) {
	ctx := context.Background()
	dbSession := testMachineInitDB(t)
	defer dbSession.Close()

	common.TestSetupSchema(t, dbSession)

	ipOrg1 := "test-ip-org-1"
	pvu := testMachineBuildUser(t, dbSession, uuid.NewString(), []string{ipOrg1}, []string{authz.ProviderAdminRole})
	ip := testMachineBuildInfrastructureProvider(t, dbSession, ipOrg1, "infra-provider-1")
	require.NotNil(t, ip)
	site := testMachineBuildSite(t, dbSession, ip, "test-site-1", cdbm.SiteStatusRegistered)
	require.NotNil(t, site)

	cfg := common.GetTestConfig()
	ctx = common.TestCommonTraceProviderSetup(t, ctx)

	var workflowResponse []*corev1.MachineValidationExternalConfig
	for i := 0; i < 20; i++ {
		workflowResponse = append(workflowResponse, &corev1.MachineValidationExternalConfig{
			Name: fmt.Sprintf("test-ext-cfg-%d", i),
		})
	}

	tcfg, _ := cfg.GetTemporalConfig()
	scp := sc.NewClientPool(tcfg)

	scpClient := newMockCoreProxyResponseClient(t, corev1.Forge_GetMachineValidationExternalConfigs_FullMethodName, func() proto.Message {
		return &corev1.GetMachineValidationExternalConfigsResponse{Configs: workflowResponse}
	})
	scpClientWithTimeout := newMockCoreProxyTimeoutClient(corev1.Forge_GetMachineValidationExternalConfigs_FullMethodName)

	tests := []struct {
		name           string
		reqOrgName     string
		user           *cdbm.User
		expectedErr    bool
		expectedStatus int
		scpClient      *tmocks.Client
	}{
		{
			name:           "error when user not found in request context",
			reqOrgName:     ipOrg1,
			user:           nil,
			expectedErr:    true,
			expectedStatus: http.StatusInternalServerError,
			scpClient:      scpClient,
		},
		{
			name:           "error when user not found in org",
			reqOrgName:     "SomeOrg",
			user:           pvu,
			expectedErr:    true,
			expectedStatus: http.StatusForbidden,
			scpClient:      scpClient,
		},
		{
			name:           "error when proxy workflow times out",
			reqOrgName:     ipOrg1,
			user:           pvu,
			expectedErr:    true,
			expectedStatus: http.StatusGatewayTimeout,
			scpClient:      scpClientWithTimeout,
		},
		{
			name:           "no error",
			reqOrgName:     ipOrg1,
			user:           pvu,
			expectedErr:    false,
			expectedStatus: http.StatusOK,
			scpClient:      scpClient,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			scp.IDClientMap[site.ID.String()] = tc.scpClient
			e := echo.New()
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
			rec := httptest.NewRecorder()

			ec := e.NewContext(req, rec)
			ec.SetParamNames("orgName", "siteID")
			ec.SetParamValues(tc.reqOrgName, site.ID.String())
			if tc.user != nil {
				ec.Set("user", tc.user)
			}
			ec.SetRequest(ec.Request().WithContext(ctx))

			cosh := NewGetAllMachineValidationExternalConfigHandler(dbSession, scp)
			require.NoError(t, cosh.Handle(ec))
			assert.Equal(t, tc.expectedErr, rec.Code != http.StatusOK)
			assert.Equal(t, tc.expectedStatus, rec.Code)
			if !tc.expectedErr {
				var apiResponse []*model.APIMachineValidationExternalConfig
				require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &apiResponse))
				assert.Len(t, apiResponse, len(workflowResponse))
				for i, expected := range workflowResponse {
					assert.Equal(t, expected.Name, apiResponse[i].Name)
				}
			}
		})
	}
}

func TestGetMachineValidationExternalConfigHandler(t *testing.T) {
	ctx := context.Background()
	dbSession := testMachineInitDB(t)
	defer dbSession.Close()

	common.TestSetupSchema(t, dbSession)

	ipOrg1 := "test-ip-org-1"
	pvu := testMachineBuildUser(t, dbSession, uuid.NewString(), []string{ipOrg1}, []string{authz.ProviderAdminRole})
	ip := testMachineBuildInfrastructureProvider(t, dbSession, ipOrg1, "infra-provider-1")
	require.NotNil(t, ip)
	site := testMachineBuildSite(t, dbSession, ip, "test-site-1", cdbm.SiteStatusRegistered)
	require.NotNil(t, site)

	cfg := common.GetTestConfig()
	ctx = common.TestCommonTraceProviderSetup(t, ctx)

	expCfgName := "test-ext-cfg-13"
	workflowResponse := []*corev1.MachineValidationExternalConfig{
		{Name: expCfgName},
	}

	tcfg, _ := cfg.GetTemporalConfig()
	scp := sc.NewClientPool(tcfg)

	scpClient := newMockCoreProxyResponseClient(t, corev1.Forge_GetMachineValidationExternalConfigs_FullMethodName, func() proto.Message {
		return &corev1.GetMachineValidationExternalConfigsResponse{Configs: workflowResponse}
	})
	scpEmptyClient := newMockCoreProxyResponseClient(t, corev1.Forge_GetMachineValidationExternalConfigs_FullMethodName, func() proto.Message {
		return &corev1.GetMachineValidationExternalConfigsResponse{}
	})
	scpClientWithTimeout := newMockCoreProxyTimeoutClient(corev1.Forge_GetMachineValidationExternalConfigs_FullMethodName)

	tests := []struct {
		name           string
		reqOrgName     string
		user           *cdbm.User
		expectedErr    bool
		expectedStatus int
		scpClient      *tmocks.Client
	}{
		{
			name:           "error when user not found in request context",
			reqOrgName:     ipOrg1,
			user:           nil,
			expectedErr:    true,
			expectedStatus: http.StatusInternalServerError,
			scpClient:      scpClient,
		},
		{
			name:           "error when user not found in org",
			reqOrgName:     "SomeOrg",
			user:           pvu,
			expectedErr:    true,
			expectedStatus: http.StatusForbidden,
			scpClient:      scpClient,
		},
		{
			name:           "error when proxy workflow times out",
			reqOrgName:     ipOrg1,
			user:           pvu,
			expectedErr:    true,
			expectedStatus: http.StatusGatewayTimeout,
			scpClient:      scpClientWithTimeout,
		},
		{
			name:           "error when no config returned",
			reqOrgName:     ipOrg1,
			user:           pvu,
			expectedErr:    true,
			expectedStatus: http.StatusNotFound,
			scpClient:      scpEmptyClient,
		},
		{
			name:           "no error",
			reqOrgName:     ipOrg1,
			user:           pvu,
			expectedErr:    false,
			expectedStatus: http.StatusOK,
			scpClient:      scpClient,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			scp.IDClientMap[site.ID.String()] = tc.scpClient
			e := echo.New()
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
			rec := httptest.NewRecorder()

			ec := e.NewContext(req, rec)
			ec.SetParamNames("orgName", "siteID", "cfgName")
			ec.SetParamValues(tc.reqOrgName, site.ID.String(), expCfgName)
			if tc.user != nil {
				ec.Set("user", tc.user)
			}
			ec.SetRequest(ec.Request().WithContext(ctx))

			cosh := NewGetMachineValidationExternalConfigHandler(dbSession, scp)
			require.NoError(t, cosh.Handle(ec))
			assert.Equal(t, tc.expectedErr, rec.Code != http.StatusOK)
			assert.Equal(t, tc.expectedStatus, rec.Code)
			if !tc.expectedErr {
				var apiResponse *model.APIMachineValidationExternalConfig
				require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &apiResponse))
				require.NotNil(t, apiResponse)
				assert.Equal(t, expCfgName, apiResponse.Name)
			}
		})
	}
}

func TestDeleteMachineValidationExternalConfigHandler_Handle(t *testing.T) {
	ctx := context.Background()
	dbSession := testMachineInitDB(t)
	defer dbSession.Close()

	common.TestSetupSchema(t, dbSession)

	ipOrg1 := "test-ip-org-1"
	pvu := testMachineBuildUser(t, dbSession, uuid.NewString(), []string{ipOrg1}, []string{authz.ProviderAdminRole})
	ip := testMachineBuildInfrastructureProvider(t, dbSession, ipOrg1, "infra-provider-1")
	require.NotNil(t, ip)
	site := testMachineBuildSite(t, dbSession, ip, "test-site-1", cdbm.SiteStatusRegistered)
	require.NotNil(t, site)

	cfg := common.GetTestConfig()
	ctx = common.TestCommonTraceProviderSetup(t, ctx)

	extCfgName := "ext-cfg-1"

	tcfg, _ := cfg.GetTemporalConfig()
	scp := sc.NewClientPool(tcfg)

	workflowFailure := func(cause error) error {
		var suite testsuite.WorkflowTestSuite
		env := suite.NewTestWorkflowEnvironment()
		env.ExecuteWorkflow(func(workflow.Context) error { return cause })
		return env.GetWorkflowError()
	}

	tests := []struct {
		name           string
		reqOrgName     string
		user           *cdbm.User
		expectedErr    bool
		expectedStatus int
		expectWorkflow bool
		workflowErr    error
	}{
		{
			name:           "error when user not found in request context",
			reqOrgName:     ipOrg1,
			user:           nil,
			expectedErr:    true,
			expectedStatus: http.StatusInternalServerError,
			expectWorkflow: false,
		},
		{
			name:           "error when user not found in org",
			reqOrgName:     "SomeOrg",
			user:           pvu,
			expectedErr:    true,
			expectedStatus: http.StatusForbidden,
			expectWorkflow: false,
		},
		{
			name:           "error when proxy workflow times out",
			reqOrgName:     ipOrg1,
			user:           pvu,
			expectedErr:    true,
			expectedStatus: http.StatusGatewayTimeout,
			expectWorkflow: true,
			workflowErr:    tp.NewTimeoutError(enums.TIMEOUT_TYPE_UNSPECIFIED, nil, nil),
		},
		{
			name:           "site NotFound returns 404",
			reqOrgName:     ipOrg1,
			user:           pvu,
			expectedErr:    true,
			expectedStatus: http.StatusNotFound,
			expectWorkflow: true,
			workflowErr:    workflowFailure(swe.WrapErr(status.Error(codes.NotFound, "config absent"))),
		},
		{
			name:           "unavailable is not config absence",
			reqOrgName:     ipOrg1,
			user:           pvu,
			expectedErr:    true,
			expectedStatus: http.StatusServiceUnavailable,
			expectWorkflow: true,
			workflowErr:    swe.WrapErr(status.Error(codes.Unavailable, "config not found")),
		},
		{
			name:           "no error",
			reqOrgName:     ipOrg1,
			user:           pvu,
			expectedErr:    false,
			expectedStatus: http.StatusAccepted,
			expectWorkflow: true,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			scpClient := &tmocks.Client{}
			scpClient.Test(t)
			t.Cleanup(func() {
				scpClient.AssertExpectations(t)
			})
			if tc.expectWorkflow {
				deleteWorkflowRun := &tmocks.WorkflowRun{}
				deleteWorkflowRun.Test(t)
				t.Cleanup(func() {
					deleteWorkflowRun.AssertExpectations(t)
				})
				deleteWorkflowRun.On("Get", mock.Anything, mock.Anything).Return(tc.workflowErr).Once()
				scpClient.On(
					"ExecuteWorkflow",
					mock.Anything,
					mock.AnythingOfType("internal.StartWorkflowOptions"),
					grpcproxy.Core.WorkflowName,
					mock.MatchedBy(func(req grpcproxy.Request) bool {
						if req.FullMethod != corev1.Forge_RemoveMachineValidationExternalConfig_FullMethodName {
							return false
						}
						var protoReq corev1.RemoveMachineValidationExternalConfigRequest
						if err := protojson.Unmarshal(req.RequestJSON, &protoReq); err != nil {
							return false
						}
						return protoReq.GetName() == extCfgName
					}),
				).Return(deleteWorkflowRun, nil).Once()
			}
			scp.IDClientMap[site.ID.String()] = scpClient

			e := echo.New()
			req := httptest.NewRequest(http.MethodDelete, "/", nil)
			req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
			rec := httptest.NewRecorder()

			ec := e.NewContext(req, rec)
			ec.SetParamNames("orgName", "siteID", "cfgName")
			ec.SetParamValues(tc.reqOrgName, site.ID.String(), extCfgName)
			if tc.user != nil {
				ec.Set("user", tc.user)
			}
			ec.SetRequest(ec.Request().WithContext(ctx))

			cosh := NewDeleteMachineValidationExternalConfigHandler(dbSession, scp)
			require.NoError(t, cosh.Handle(ec))
			assert.Equal(t, tc.expectedErr, rec.Code != http.StatusAccepted)
			assert.Equal(t, tc.expectedStatus, rec.Code)
			if !tc.expectedErr {
				assertDeletionAcceptedResponse(t, rec.Body.Bytes())
			} else {
				var response struct {
					Message string `json:"message"`
				}
				require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &response))
				assert.NotEmpty(t, response.Message)
			}
		})
	}
}
