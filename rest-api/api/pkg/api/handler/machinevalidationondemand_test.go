// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/labstack/echo/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	tmocks "go.temporal.io/sdk/mocks"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/NVIDIA/infra-controller/rest-api/api/pkg/api/handler/util/common"
	"github.com/NVIDIA/infra-controller/rest-api/api/pkg/api/model"
	"github.com/NVIDIA/infra-controller/rest-api/api/pkg/api/pagination"
	sc "github.com/NVIDIA/infra-controller/rest-api/api/pkg/client/site"
	authz "github.com/NVIDIA/infra-controller/rest-api/auth/pkg/authorization"
	"github.com/NVIDIA/infra-controller/rest-api/common/pkg/grpcproxy"
	cutil "github.com/NVIDIA/infra-controller/rest-api/common/pkg/util"
	cdb "github.com/NVIDIA/infra-controller/rest-api/db/pkg/db"
	cdbm "github.com/NVIDIA/infra-controller/rest-api/db/pkg/db/model"
	corev1 "github.com/NVIDIA/infra-controller/rest-api/proto/core/gen/v1"
)

type machineValidationOnDemandHandlerFixture struct {
	dbSession  *cdb.Session
	org        string
	machineID  string
	siteID     uuid.UUID
	user       interface{}
	handler    echo.HandlerFunc
	proxiedReq *grpcproxy.Request
}

func newMachineValidationOnDemandHandlerFixture(t *testing.T, response *corev1.MachineValidationOnDemandResponse) machineValidationOnDemandHandlerFixture {
	t.Helper()

	dbSession := common.TestInitDB(t)
	t.Cleanup(dbSession.Close)
	common.TestSetupSchema(t, dbSession)

	org := "test-org"
	user := common.TestBuildUser(t, dbSession, "test-starfleet-id", org, []string{authz.ProviderAdminRole})
	provider := common.TestBuildInfrastructureProvider(t, dbSession, "Test Infrastructure Provider", org, user)
	site := common.TestBuildSite(t, dbSession, provider, "Test Site", user)
	siteDAO := cdbm.NewSiteDAO(dbSession)
	_, err := siteDAO.Update(context.Background(), nil, cdbm.SiteUpdateInput{
		SiteID: site.ID,
		Status: cutil.GetPtr(cdbm.SiteStatusRegistered),
	})
	require.NoError(t, err)
	instanceType := common.TestBuildInstanceType(t, dbSession, "test-instance-type", cutil.GetPtr(site.ID), site, nil, user)
	machine := common.TestBuildMachine(t, dbSession, provider, site, &instanceType.ID, cutil.GetPtr("test-controller-machine-type"), cdbm.MachineStatusReady)

	proxiedReq := &grpcproxy.Request{}
	workflowRun := &tmocks.WorkflowRun{}
	workflowRun.On("Get", mock.Anything, mock.Anything).Run(func(args mock.Arguments) {
		if response == nil {
			return
		}
		out := args.Get(1).(*grpcproxy.Response)
		responseJSON, err := protojson.Marshal(response)
		require.NoError(t, err)
		out.ResponseJSON = responseJSON
	}).Return(nil)

	siteTemporalClient := &tmocks.Client{}
	siteTemporalClient.On(
		"ExecuteWorkflow",
		mock.Anything,
		mock.Anything,
		grpcproxy.Core.WorkflowName,
		mock.MatchedBy(func(request grpcproxy.Request) bool {
			*proxiedReq = request
			return true
		}),
	).Return(workflowRun, nil)

	clientPool := sc.NewClientPool(nil)
	clientPool.IDClientMap[site.ID.String()] = siteTemporalClient

	handler := NewCreateMachineValidationRunHandler(dbSession, clientPool, common.GetTestConfig())
	return machineValidationOnDemandHandlerFixture{
		dbSession:  dbSession,
		org:        org,
		machineID:  machine.ID,
		siteID:     site.ID,
		user:       user,
		handler:    handler.Handle,
		proxiedReq: proxiedReq,
	}
}

func (f machineValidationOnDemandHandlerFixture) request(t *testing.T, body any) *httptest.ResponseRecorder {
	t.Helper()

	var requestBody []byte
	if body != nil {
		bodyBytes, err := json.Marshal(body)
		require.NoError(t, err)
		requestBody = bodyBytes
	}

	e := echo.New()
	request := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(requestBody))
	if body != nil {
		request.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
	}
	recorder := httptest.NewRecorder()
	echoContext := e.NewContext(request, recorder)
	echoContext.SetParamNames("orgName", "id")
	echoContext.SetParamValues(f.org, f.machineID)
	echoContext.Set("user", f.user)

	require.NoError(t, f.handler(echoContext))
	return recorder
}

func TestCreateMachineValidationRunHandlerProxiesRequest(t *testing.T) {
	context := "OnDemand"
	fixture := newMachineValidationOnDemandHandlerFixture(t, &corev1.MachineValidationOnDemandResponse{
		ValidationId: &corev1.MachineValidationId{Value: "validation-1"},
		Run: &corev1.MachineValidationRun{
			ValidationId: &corev1.MachineValidationId{Value: "validation-1"},
			MachineId:    &corev1.MachineId{Id: "machine-1"},
			Name:         "Test_machine-1",
			Context:      &context,
		},
	})
	request := model.APIMachineValidationRunCreateRequest{
		Tags:               []string{"history"},
		AllowedTests:       []string{"GPU_BANDWIDTH"},
		RunUnverifiedTests: true,
		Contexts:           []string{"OnDemand"},
	}

	recorder := fixture.request(t, request)

	assert.Equal(t, http.StatusAccepted, recorder.Code)
	assert.Equal(t, corev1.Forge_OnDemandMachineValidation_FullMethodName, fixture.proxiedReq.FullMethod)
	assert.Empty(t, fixture.proxiedReq.EncryptedSecrets)

	var coreRequest corev1.MachineValidationOnDemandRequest
	require.NoError(t, protojson.Unmarshal(fixture.proxiedReq.RequestJSON, &coreRequest))
	assert.Equal(t, fixture.machineID, coreRequest.GetMachineId().GetId())
	assert.Equal(t, corev1.MachineValidationOnDemandRequest_Start, coreRequest.GetAction())
	assert.Equal(t, request.Tags, coreRequest.GetTags())
	assert.Equal(t, request.AllowedTests, coreRequest.GetAllowedTests())
	assert.True(t, coreRequest.GetRunUnverfiedTests())
	assert.Equal(t, request.Contexts, coreRequest.GetContexts())

	var apiResponse model.APIMachineValidationRun
	require.NoError(t, json.Unmarshal(recorder.Body.Bytes(), &apiResponse))
	assert.Equal(t, "validation-1", apiResponse.ValidationID)
	assert.Equal(t, "machine-1", apiResponse.MachineID)
	assert.Equal(t, "Test_machine-1", apiResponse.Name)
	assert.Equal(t, "OnDemand", apiResponse.Context)
}

func TestCreateMachineValidationRunHandlerAcceptsEmptyOptions(t *testing.T) {
	fixture := newMachineValidationOnDemandHandlerFixture(t, &corev1.MachineValidationOnDemandResponse{
		ValidationId: &corev1.MachineValidationId{Value: "validation-1"},
	})

	recorder := fixture.request(t, nil)

	assert.Equal(t, http.StatusAccepted, recorder.Code)
	assert.Equal(t, corev1.Forge_OnDemandMachineValidation_FullMethodName, fixture.proxiedReq.FullMethod)

	var apiResponse model.APIMachineValidationRun
	require.NoError(t, json.Unmarshal(recorder.Body.Bytes(), &apiResponse))
	assert.Equal(t, "validation-1", apiResponse.ValidationID)
}

func TestCreateMachineValidationRunHandlerRequiresProviderAdmin(t *testing.T) {
	fixture := newMachineValidationOnDemandHandlerFixture(t, nil)
	fixture.user = common.TestBuildUser(t, fixture.dbSession, "viewer-starfleet-id", fixture.org, []string{authz.ProviderViewerRole})

	recorder := fixture.request(t, nil)

	assert.Equal(t, http.StatusForbidden, recorder.Code)
	assert.Empty(t, fixture.proxiedReq.FullMethod)
}

func TestCreateMachineValidationRunHandlerRejectsInvalidOptions(t *testing.T) {
	fixture := newMachineValidationOnDemandHandlerFixture(t, nil)

	recorder := fixture.request(t, model.APIMachineValidationRunCreateRequest{Tags: []string{""}})

	assert.Equal(t, http.StatusBadRequest, recorder.Code)
	assert.Contains(t, recorder.Body.String(), "Error validating Machine Validation Run creation request data")
	assert.Empty(t, fixture.proxiedReq.FullMethod)
}

func TestCreateMachineValidationRunHandlerRejectsUnknownMachine(t *testing.T) {
	fixture := newMachineValidationOnDemandHandlerFixture(t, nil)
	fixture.machineID = "missing-machine"

	recorder := fixture.request(t, nil)

	assert.Equal(t, http.StatusNotFound, recorder.Code)
	assert.Empty(t, fixture.proxiedReq.FullMethod)
}

func TestCreateMachineValidationRunHandlerRejectsMissingMachine(t *testing.T) {
	fixture := newMachineValidationOnDemandHandlerFixture(t, nil)
	_, err := cdbm.NewMachineDAO(fixture.dbSession).Update(context.Background(), nil, cdbm.MachineUpdateInput{
		MachineID:       fixture.machineID,
		IsMissingOnSite: cutil.GetPtr(true),
	})
	require.NoError(t, err)

	recorder := fixture.request(t, nil)

	assert.Equal(t, http.StatusBadRequest, recorder.Code)
	assert.Empty(t, fixture.proxiedReq.FullMethod)
}

func TestCreateMachineValidationRunHandlerRejectsUnregisteredSite(t *testing.T) {
	fixture := newMachineValidationOnDemandHandlerFixture(t, nil)
	_, err := cdbm.NewSiteDAO(fixture.dbSession).Update(context.Background(), nil, cdbm.SiteUpdateInput{
		SiteID: fixture.siteID,
		Status: cutil.GetPtr(cdbm.SiteStatusError),
	})
	require.NoError(t, err)

	recorder := fixture.request(t, nil)

	assert.Equal(t, http.StatusBadRequest, recorder.Code)
	assert.Empty(t, fixture.proxiedReq.FullMethod)
}

func TestCreateMachineValidationRunHandlerHidesForeignMachine(t *testing.T) {
	fixture := newMachineValidationOnDemandHandlerFixture(t, nil)
	otherOrg := "other-org"
	otherUser := common.TestBuildUser(t, fixture.dbSession, "other-starfleet-id", otherOrg, []string{authz.ProviderAdminRole})
	otherProvider := common.TestBuildInfrastructureProvider(t, fixture.dbSession, "Other Infrastructure Provider", otherOrg, otherUser)
	otherSite := common.TestBuildSite(t, fixture.dbSession, otherProvider, "Other Site", otherUser)
	otherInstanceType := common.TestBuildInstanceType(t, fixture.dbSession, "other-instance-type", cutil.GetPtr(otherSite.ID), otherSite, nil, otherUser)
	otherMachine := common.TestBuildMachine(t, fixture.dbSession, otherProvider, otherSite, &otherInstanceType.ID, cutil.GetPtr("test-controller-machine-type"), cdbm.MachineStatusReady)
	fixture.machineID = otherMachine.ID

	recorder := fixture.request(t, nil)

	assert.Equal(t, http.StatusNotFound, recorder.Code)
	assert.Empty(t, fixture.proxiedReq.FullMethod)
}

func mockCoreGRPCProxyClient(t *testing.T, responder func(req grpcproxy.Request) (proto.Message, error)) (*tmocks.Client, *[]grpcproxy.Request) {
	t.Helper()

	var calls []grpcproxy.Request
	var currentReq grpcproxy.Request

	workflowRun := &tmocks.WorkflowRun{}
	workflowRun.On("Get", mock.Anything, mock.Anything).Run(func(getArgs mock.Arguments) {
		msg, err := responder(currentReq)
		require.NoError(t, err)
		if msg == nil {
			return
		}
		out := getArgs.Get(1).(*grpcproxy.Response)
		raw, mErr := protojson.Marshal(msg)
		require.NoError(t, mErr)
		out.ResponseJSON = raw
	}).Return(nil)

	siteTemporalClient := &tmocks.Client{}
	siteTemporalClient.On(
		"ExecuteWorkflow",
		mock.Anything,
		mock.Anything,
		grpcproxy.Core.WorkflowName,
		mock.MatchedBy(func(req grpcproxy.Request) bool {
			currentReq = req
			calls = append(calls, req)
			return true
		}),
	).Return(workflowRun, nil)

	return siteTemporalClient, &calls
}

func TestMachineValidationRetrievalHandlers_TenantAccess(t *testing.T) {
	dbSession := common.TestInitDB(t)
	t.Cleanup(dbSession.Close)
	common.TestSetupSchema(t, dbSession)

	providerOrg := "provider-org"
	providerUser := common.TestBuildUser(t, dbSession, "provider-user", providerOrg, []string{authz.ProviderAdminRole})
	provider := common.TestBuildInfrastructureProvider(t, dbSession, "Provider", providerOrg, providerUser)
	site := common.TestBuildSite(t, dbSession, provider, "Site", providerUser)
	_, err := cdbm.NewSiteDAO(dbSession).Update(context.Background(), nil, cdbm.SiteUpdateInput{
		SiteID: site.ID,
		Status: cutil.GetPtr(cdbm.SiteStatusRegistered),
	})
	require.NoError(t, err)
	instanceType := common.TestBuildInstanceType(t, dbSession, "it-1", cutil.GetPtr(site.ID), site, nil, providerUser)
	machine := common.TestBuildMachine(t, dbSession, provider, site, &instanceType.ID, cutil.GetPtr("type-1"), cdbm.MachineStatusReady)

	privTenantOrg := "priv-tenant-org"
	privTenantUser := common.TestBuildUser(t, dbSession, "priv-tenant-user", privTenantOrg, []string{authz.TenantAdminRole})
	privTenant := common.TestBuildTenant(t, dbSession, "PrivTenant", privTenantOrg, privTenantUser)
	_ = common.TestBuildTenantAccount(t, dbSession, provider, &privTenant.ID, privTenantOrg, cdbm.TenantAccountStatusReady, providerUser)
	testMachineEnableTenantAccountTargetedInstanceCreation(t, dbSession, provider, privTenant.ID)

	unprivTenantOrg := "unpriv-tenant-org"
	unprivTenantUser := common.TestBuildUser(t, dbSession, "unpriv-tenant-user", unprivTenantOrg, []string{authz.TenantAdminRole})
	unprivTenant := common.TestBuildTenant(t, dbSession, "UnprivTenant", unprivTenantOrg, unprivTenantUser)
	_ = common.TestBuildTenantAccount(t, dbSession, provider, &unprivTenant.ID, unprivTenantOrg, cdbm.TenantAccountStatusReady, providerUser)

	siteBlockedOrg := "site-blocked-tenant-org"
	siteBlockedUser := common.TestBuildUser(t, dbSession, "site-blocked-user", siteBlockedOrg, []string{authz.TenantAdminRole})
	siteBlockedTenant := common.TestBuildTenant(t, dbSession, "SiteBlockedTenant", siteBlockedOrg, siteBlockedUser)
	_ = common.TestBuildTenantAccount(t, dbSession, provider, &siteBlockedTenant.ID, siteBlockedOrg, cdbm.TenantAccountStatusReady, providerUser)
	testMachineEnableTenantAccountTargetedInstanceCreation(t, dbSession, provider, siteBlockedTenant.ID)
	ts := common.TestBuildTenantSite(t, dbSession, siteBlockedTenant, site, providerUser)
	tsCfg := ts.Config
	tsCfg.TargetedInstanceCreation = cutil.GetPtr(false)
	_, err = cdbm.NewTenantSiteDAO(dbSession).Update(context.Background(), nil, cdbm.TenantSiteUpdateInput{
		TenantSiteID: ts.ID,
		Config:       &tsCfg,
	})
	require.NoError(t, err)

	hbTime := time.Date(2026, 8, 3, 20, 3, 0, 0, time.UTC)
	siteTemporalClient, _ := mockCoreGRPCProxyClient(t, func(req grpcproxy.Request) (proto.Message, error) {
		switch req.FullMethod {
		case corev1.Forge_GetMachineValidationRuns_FullMethodName:
			return &corev1.MachineValidationRunList{
				Runs: []*corev1.MachineValidationRun{
					{
						ValidationId:    &corev1.MachineValidationId{Value: "val-1"},
						MachineId:       &corev1.MachineId{Id: machine.ID},
						LastHeartbeatAt: timestamppb.New(hbTime),
					},
				},
			}, nil
		case corev1.Forge_GetMachineValidationResults_FullMethodName:
			return &corev1.MachineValidationResultList{
				Results: []*corev1.MachineValidationResult{
					{
						ValidationId: &corev1.MachineValidationId{Value: "val-1"},
						TestId:       cutil.GetPtr("forge_dcgm"),
						Name:         "dcgm",
						StdOut:       "raw-stdout",
						StdErr:       "raw-stderr",
					},
				},
			}, nil
		default:
			t.Fatalf("unexpected Core method %s", req.FullMethod)
			return nil, nil
		}
	})

	scp := sc.NewClientPool(nil)
	scp.IDClientMap[site.ID.String()] = siteTemporalClient

	runsHandler := NewGetAllMachineValidationRunHandler(dbSession, scp)
	resultsHandler := NewGetMachineValidationResultsHandler(dbSession, scp)

	tests := []struct {
		desc       string
		org        string
		user       *cdbm.User
		machineID  string
		wantCode   int
		wantStdOut string
		wantStdErr string
	}{
		{
			desc:       "provider admin receives runs with heartbeat and full result output",
			org:        providerOrg,
			user:       providerUser,
			machineID:  machine.ID,
			wantCode:   http.StatusOK,
			wantStdOut: "raw-stdout",
			wantStdErr: "raw-stderr",
		},
		{
			desc:       "privileged tenant receives runs and redacted empty stdout/stderr on results",
			org:        privTenantOrg,
			user:       privTenantUser,
			machineID:  machine.ID,
			wantCode:   http.StatusOK,
			wantStdOut: "",
			wantStdErr: "",
		},
		{
			desc:      "unprivileged tenant denied with 403",
			org:       unprivTenantOrg,
			user:      unprivTenantUser,
			machineID: machine.ID,
			wantCode:  http.StatusForbidden,
		},
		{
			desc:      "tenant with site override disabling targetedInstanceCreation denied with 403",
			org:       siteBlockedOrg,
			user:      siteBlockedUser,
			machineID: machine.ID,
			wantCode:  http.StatusForbidden,
		},
		{
			desc:      "unknown machine returns 404",
			org:       privTenantOrg,
			user:      privTenantUser,
			machineID: "missing-machine-id",
			wantCode:  http.StatusNotFound,
		},
	}

	for _, tc := range tests {
		t.Run(tc.desc, func(t *testing.T) {
			e := echo.New()

			runReq := httptest.NewRequest(http.MethodGet, "/", nil)
			runRec := httptest.NewRecorder()
			runCtx := e.NewContext(runReq, runRec)
			runCtx.SetParamNames("orgName", "id")
			runCtx.SetParamValues(tc.org, tc.machineID)
			runCtx.Set("user", tc.user)
			require.NoError(t, runsHandler.Handle(runCtx))
			assert.Equal(t, tc.wantCode, runRec.Code)

			resReq := httptest.NewRequest(http.MethodGet, "/", nil)
			resRec := httptest.NewRecorder()
			resCtx := e.NewContext(resReq, resRec)
			resCtx.SetParamNames("orgName", "id")
			resCtx.SetParamValues(tc.org, tc.machineID)
			resCtx.Set("user", tc.user)
			require.NoError(t, resultsHandler.Handle(resCtx))
			assert.Equal(t, tc.wantCode, resRec.Code)

			if tc.wantCode == http.StatusOK {
				var runs []model.APIMachineValidationRun
				require.NoError(t, json.Unmarshal(runRec.Body.Bytes(), &runs))
				require.Len(t, runs, 1)
				require.NotNil(t, runs[0].LastHeartbeatAt)
				assert.Equal(t, hbTime, *runs[0].LastHeartbeatAt)

				var results []model.APIMachineValidationResult
				require.NoError(t, json.Unmarshal(resRec.Body.Bytes(), &results))
				require.Len(t, results, 1)
				assert.Equal(t, tc.wantStdOut, results[0].StdOut)
				assert.Equal(t, tc.wantStdErr, results[0].StdErr)
			}
		})
	}
}

func TestMachineValidationTestHandlers_Handle(t *testing.T) {
	dbSession := common.TestInitDB(t)
	t.Cleanup(dbSession.Close)
	common.TestSetupSchema(t, dbSession)

	org := "provider-org"
	adminUser := common.TestBuildUser(t, dbSession, "admin-user", org, []string{authz.ProviderAdminRole})
	viewerUser := common.TestBuildUser(t, dbSession, "viewer-user", org, []string{authz.ProviderViewerRole})
	provider := common.TestBuildInfrastructureProvider(t, dbSession, "Provider", org, adminUser)
	site := common.TestBuildSite(t, dbSession, provider, "Site", adminUser)
	_, err := cdbm.NewSiteDAO(dbSession).Update(context.Background(), nil, cdbm.SiteUpdateInput{
		SiteID: site.ID,
		Status: cutil.GetPtr(cdbm.SiteStatusRegistered),
	})
	require.NoError(t, err)

	validImage := "nvcr.io/nvidia/dcgm-plugin:1.0.0@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	protoPlugin := &corev1.MachineValidationPlugin{
		Type:           "container",
		Image:          validImage,
		Entrypoint:     []string{"/usr/bin/plugin"},
		ParametersJson: "{}",
		Privileged:     true,
		HostAccessFull: true,
	}

	siteClient, calls := mockCoreGRPCProxyClient(t, func(req grpcproxy.Request) (proto.Message, error) {
		switch req.FullMethod {
		case corev1.Forge_GetMachineValidationTests_FullMethodName:
			var getReq corev1.MachineValidationTestsGetRequest
			require.NoError(t, protojson.Unmarshal(req.RequestJSON, &getReq))
			if getReq.GetTestId() == "missing_test" {
				return &corev1.MachineValidationTestsGetResponse{}, nil
			}
			if getReq.IsEnabled != nil && *getReq.IsEnabled {
				return &corev1.MachineValidationTestsGetResponse{}, nil
			}
			if getReq.Version != nil {
				return &corev1.MachineValidationTestsGetResponse{
					Tests: []*corev1.MachineValidationTest{
						{
							TestId:           getReq.GetTestId(),
							Name:             "dcgm-plugin",
							Version:          getReq.GetVersion(),
							Verified:         true,
							IsEnabled:        true,
							FullHostApproved: true,
							Plugin:           protoPlugin,
						},
					},
				}, nil
			}
			return &corev1.MachineValidationTestsGetResponse{
				Tests: []*corev1.MachineValidationTest{
					{TestId: "forge_dcgm", Name: "dcgm", Version: "V2-T100", Plugin: protoPlugin},
					{TestId: "forge_dcgm", Name: "dcgm", Version: "V10-T200", Plugin: protoPlugin},
				},
			}, nil
		case corev1.Forge_AddMachineValidationTest_FullMethodName:
			return &corev1.MachineValidationTestAddUpdateResponse{
				TestId:  "forge_dcgm",
				Version: "V1-T100",
			}, nil
		case corev1.Forge_MachineValidationTestEnableDisableTest_FullMethodName:
			return &corev1.MachineValidationTestEnableDisableTestResponse{Message: "Success"}, nil
		case corev1.Forge_MachineValidationTestVerfied_FullMethodName:
			return &corev1.MachineValidationTestVerfiedResponse{Message: "Success"}, nil
		case corev1.Forge_MachineValidationTestApproveFullHost_FullMethodName:
			return &corev1.MachineValidationTestFullHostApprovalResponse{Message: "Success"}, nil
		default:
			t.Fatalf("unexpected Core method %s", req.FullMethod)
			return nil, nil
		}
	})

	scp := sc.NewClientPool(nil)
	scp.IDClientMap[site.ID.String()] = siteClient

	tests := []struct {
		desc        string
		method      string
		query       url.Values
		paramNames  []string
		paramValues []string
		body        any
		user        *cdbm.User
		handler     echo.HandlerFunc
		wantCode    int
		wantMethods []string
		checkBody   func(t *testing.T, rec *httptest.ResponseRecorder)
	}{
		{
			desc:        "list tests orders V10 before V2 on default VERSION_DESC",
			method:      http.MethodGet,
			query:       url.Values{"siteId": {site.ID.String()}},
			paramNames:  []string{"orgName"},
			paramValues: []string{org},
			user:        adminUser,
			handler:     NewGetAllMachineValidationTestsHandler(dbSession, scp).Handle,
			wantCode:    http.StatusOK,
			wantMethods: []string{corev1.Forge_GetMachineValidationTests_FullMethodName},
			checkBody: func(t *testing.T, rec *httptest.ResponseRecorder) {
				var items []model.APIMachineValidationTest
				require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &items))
				require.Len(t, items, 2)
				assert.Equal(t, "V10-T200", items[0].Version)
				assert.Equal(t, "V2-T100", items[1].Version)
				assert.NotEmpty(t, rec.Header().Get(pagination.ResponseHeaderName))
			},
		},
		{
			desc:        "list versions returns 404 when testId has no revisions on Site",
			method:      http.MethodGet,
			query:       url.Values{"siteId": {site.ID.String()}},
			paramNames:  []string{"orgName", "testId"},
			paramValues: []string{org, "missing_test"},
			user:        adminUser,
			handler:     NewGetAllMachineValidationTestVersionsHandler(dbSession, scp).Handle,
			wantCode:    http.StatusNotFound,
			wantMethods: []string{corev1.Forge_GetMachineValidationTests_FullMethodName},
		},
		{
			desc:        "list versions returns 200 empty array when testId exists but filter excludes all revisions",
			method:      http.MethodGet,
			query:       url.Values{"siteId": {site.ID.String()}, "isEnabled": {"true"}},
			paramNames:  []string{"orgName", "testId"},
			paramValues: []string{org, "forge_dcgm"},
			user:        adminUser,
			handler:     NewGetAllMachineValidationTestVersionsHandler(dbSession, scp).Handle,
			wantCode:    http.StatusOK,
			wantMethods: []string{
				corev1.Forge_GetMachineValidationTests_FullMethodName,
				corev1.Forge_GetMachineValidationTests_FullMethodName,
			},
			checkBody: func(t *testing.T, rec *httptest.ResponseRecorder) {
				var items []model.APIMachineValidationTest
				require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &items))
				assert.Empty(t, items)
			},
		},
		{
			desc:        "create plugin revision returns 201 with plugin and fullHostApproved",
			method:      http.MethodPost,
			paramNames:  []string{"orgName"},
			paramValues: []string{org},
			body: model.APIMachineValidationTestCreateRequest{
				SiteID: site.ID.String(),
				Name:   "dcgm-plugin",
				Plugin: &model.APIMachineValidationPluginCreateRequest{
					Image:          validImage,
					Entrypoint:     []string{"/usr/bin/plugin"},
					Privileged:     cutil.GetPtr(true),
					HostAccessFull: cutil.GetPtr(true),
				},
			},
			user:     adminUser,
			handler:  NewCreateMachineValidationTestHandler(dbSession, scp).Handle,
			wantCode: http.StatusCreated,
			wantMethods: []string{
				corev1.Forge_AddMachineValidationTest_FullMethodName,
				corev1.Forge_GetMachineValidationTests_FullMethodName,
			},
			checkBody: func(t *testing.T, rec *httptest.ResponseRecorder) {
				var got model.APIMachineValidationTest
				require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
				assert.Equal(t, "forge_dcgm", got.TestID)
				require.NotNil(t, got.Plugin)
				assert.Equal(t, validImage, got.Plugin.Image)
			},
		},
		{
			desc:        "update revision enablement calls MachineValidationTestEnableDisableTest",
			method:      http.MethodPatch,
			paramNames:  []string{"orgName", "testId", "version"},
			paramValues: []string{org, "forge_dcgm", "V1-T100"},
			body: model.APIMachineValidationTestUpdateRequest{
				SiteID:    site.ID.String(),
				IsEnabled: cutil.GetPtr(false),
			},
			user:     adminUser,
			handler:  NewUpdateMachineValidationTestHandler(dbSession, scp).Handle,
			wantCode: http.StatusOK,
			wantMethods: []string{
				corev1.Forge_MachineValidationTestEnableDisableTest_FullMethodName,
				corev1.Forge_GetMachineValidationTests_FullMethodName,
			},
		},
		{
			desc:        "verify revision calls MachineValidationTestVerfied",
			method:      http.MethodPost,
			paramNames:  []string{"orgName", "testId", "version"},
			paramValues: []string{org, "forge_dcgm", "V1-T100"},
			body:        model.APIMachineValidationTestActionRequest{SiteID: site.ID.String()},
			user:        adminUser,
			handler:     NewVerifyMachineValidationTestHandler(dbSession, scp).Handle,
			wantCode:    http.StatusOK,
			wantMethods: []string{
				corev1.Forge_MachineValidationTestVerfied_FullMethodName,
				corev1.Forge_GetMachineValidationTests_FullMethodName,
			},
		},
		{
			desc:        "approve full host calls MachineValidationTestApproveFullHost",
			method:      http.MethodPost,
			paramNames:  []string{"orgName", "testId", "version"},
			paramValues: []string{org, "forge_dcgm", "V1-T100"},
			body:        model.APIMachineValidationTestActionRequest{SiteID: site.ID.String()},
			user:        adminUser,
			handler:     NewApproveMachineValidationTestFullHostHandler(dbSession, scp).Handle,
			wantCode:    http.StatusOK,
			wantMethods: []string{
				corev1.Forge_MachineValidationTestApproveFullHost_FullMethodName,
				corev1.Forge_GetMachineValidationTests_FullMethodName,
			},
		},
		{
			desc:        "viewer role denied with 403 before site lookup",
			method:      http.MethodGet,
			query:       url.Values{"siteId": {"not-a-uuid"}},
			paramNames:  []string{"orgName", "testId", "version"},
			paramValues: []string{org, "forge_dcgm", "V1-T100"},
			user:        viewerUser,
			handler:     NewGetMachineValidationTestHandler(dbSession, scp).Handle,
			wantCode:    http.StatusForbidden,
		},
	}

	for _, tc := range tests {
		t.Run(tc.desc, func(t *testing.T) {
			*calls = nil
			var rawBody []byte
			if tc.body != nil {
				encoded, mErr := json.Marshal(tc.body)
				require.NoError(t, mErr)
				rawBody = encoded
			}
			target := "/"
			if len(tc.query) > 0 {
				target += "?" + tc.query.Encode()
			}
			e := echo.New()
			req := httptest.NewRequest(tc.method, target, bytes.NewReader(rawBody))
			if tc.body != nil {
				req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
			}
			rec := httptest.NewRecorder()
			c := e.NewContext(req, rec)
			c.SetParamNames(tc.paramNames...)
			c.SetParamValues(tc.paramValues...)
			c.Set("user", tc.user)

			require.NoError(t, tc.handler(c))
			assert.Equal(t, tc.wantCode, rec.Code)

			var gotMethods []string
			for _, call := range *calls {
				gotMethods = append(gotMethods, call.FullMethod)
			}
			assert.Equal(t, tc.wantMethods, gotMethods)
			if tc.checkBody != nil {
				tc.checkBody(t, rec)
			}
		})
	}
}

func TestMachineValidationExecutionHandlers_Handle(t *testing.T) {
	dbSession := common.TestInitDB(t)
	t.Cleanup(dbSession.Close)
	common.TestSetupSchema(t, dbSession)

	org := "provider-org"
	adminUser := common.TestBuildUser(t, dbSession, "admin-user", org, []string{authz.ProviderAdminRole})
	provider := common.TestBuildInfrastructureProvider(t, dbSession, "Provider", org, adminUser)
	site := common.TestBuildSite(t, dbSession, provider, "Site", adminUser)
	_, err := cdbm.NewSiteDAO(dbSession).Update(context.Background(), nil, cdbm.SiteUpdateInput{
		SiteID: site.ID,
		Status: cutil.GetPtr(cdbm.SiteStatusRegistered),
	})
	require.NoError(t, err)
	instanceType := common.TestBuildInstanceType(t, dbSession, "it-1", cutil.GetPtr(site.ID), site, nil, adminUser)
	machine := common.TestBuildMachine(t, dbSession, provider, site, &instanceType.ID, cutil.GetPtr("type-1"), cdbm.MachineStatusReady)

	ownedRunID := uuid.NewString()
	emptyRunID := uuid.NewString()
	foreignRunID := uuid.NewString()
	item1ID := uuid.NewString()
	item2ID := uuid.NewString()
	foreignItemID := uuid.NewString()
	attempt1ID := uuid.NewString()
	foreignAttemptID := uuid.NewString()

	siteClient, calls := mockCoreGRPCProxyClient(t, func(req grpcproxy.Request) (proto.Message, error) {
		switch req.FullMethod {
		case corev1.Forge_GetMachineValidationRuns_FullMethodName:
			return &corev1.MachineValidationRunList{
				Runs: []*corev1.MachineValidationRun{
					{ValidationId: &corev1.MachineValidationId{Value: ownedRunID}, MachineId: &corev1.MachineId{Id: machine.ID}},
					{ValidationId: &corev1.MachineValidationId{Value: emptyRunID}, MachineId: &corev1.MachineId{Id: machine.ID}},
				},
			}, nil
		case corev1.Forge_FindMachineValidationRunItemIds_FullMethodName:
			var filter corev1.MachineValidationRunItemSearchFilter
			require.NoError(t, protojson.Unmarshal(req.RequestJSON, &filter))
			if filter.GetValidationId().GetValue() == emptyRunID {
				return &corev1.MachineValidationRunItemIdList{}, nil
			}
			return &corev1.MachineValidationRunItemIdList{
				RunItemIds: []*corev1.UUID{{Value: item1ID}, {Value: item2ID}},
			}, nil
		case corev1.Forge_FindMachineValidationRunItemsByIds_FullMethodName:
			var byIDs corev1.MachineValidationRunItemsByIdsRequest
			require.NoError(t, protojson.Unmarshal(req.RequestJSON, &byIDs))
			var items []*corev1.MachineValidationRunItem
			for _, id := range byIDs.GetRunItemIds() {
				switch id.GetValue() {
				case item1ID:
					items = append(items, &corev1.MachineValidationRunItem{
						RunItemId:    &corev1.UUID{Value: item1ID},
						ValidationId: &corev1.MachineValidationId{Value: ownedRunID},
						TestId:       "forge_a",
						DisplayName:  "test-a",
						State:        "Success",
						OrderIndex:   1,
					})
				case item2ID:
					items = append(items, &corev1.MachineValidationRunItem{
						RunItemId:    &corev1.UUID{Value: item2ID},
						ValidationId: &corev1.MachineValidationId{Value: ownedRunID},
						TestId:       "forge_b",
						DisplayName:  "test-b",
						State:        "Running",
						OrderIndex:   2,
					})
				case foreignItemID:
					items = append(items, &corev1.MachineValidationRunItem{
						RunItemId:    &corev1.UUID{Value: foreignItemID},
						ValidationId: &corev1.MachineValidationId{Value: foreignRunID},
						TestId:       "forge_other",
						DisplayName:  "other",
						State:        "Pending",
						OrderIndex:   1,
					})
				}
			}
			return &corev1.MachineValidationRunItemList{RunItems: items}, nil
		case corev1.Forge_FindMachineValidationAttempts_FullMethodName:
			return &corev1.MachineValidationAttemptList{
				Attempts: []*corev1.MachineValidationAttempt{
					{
						AttemptId:     &corev1.UUID{Value: attempt1ID},
						RunItemId:     &corev1.UUID{Value: item1ID},
						AttemptNumber: 1,
						State:         "Success",
					},
				},
			}, nil
		case corev1.Forge_GetMachineValidationAttempt_FullMethodName:
			var getReq corev1.MachineValidationAttemptGetRequest
			require.NoError(t, protojson.Unmarshal(req.RequestJSON, &getReq))
			if getReq.GetAttemptId().GetValue() == foreignAttemptID {
				return &corev1.MachineValidationAttempt{
					AttemptId:     &corev1.UUID{Value: foreignAttemptID},
					RunItemId:     &corev1.UUID{Value: item2ID},
					AttemptNumber: 1,
					State:         "Failed",
				}, nil
			}
			return &corev1.MachineValidationAttempt{
				AttemptId:     &corev1.UUID{Value: attempt1ID},
				RunItemId:     &corev1.UUID{Value: item1ID},
				AttemptNumber: 1,
				State:         "Success",
			}, nil
		default:
			t.Fatalf("unexpected Core method %s", req.FullMethod)
			return nil, nil
		}
	})

	scp := sc.NewClientPool(nil)
	scp.IDClientMap[site.ID.String()] = siteClient

	tests := []struct {
		desc        string
		query       url.Values
		paramNames  []string
		paramValues []string
		handler     echo.HandlerFunc
		wantCode    int
		wantMethods []string
		checkBody   func(t *testing.T, rec *httptest.ResponseRecorder)
	}{
		{
			desc:        "run items rejects validationId that does not belong to machine with 404",
			paramNames:  []string{"orgName", "id", "validationId"},
			paramValues: []string{org, machine.ID, foreignRunID},
			handler:     NewGetAllMachineValidationRunItemsHandler(dbSession, scp).Handle,
			wantCode:    http.StatusNotFound,
			wantMethods: []string{corev1.Forge_GetMachineValidationRuns_FullMethodName},
		},
		{
			desc:        "run items skips FindMachineValidationRunItemsByIds when run has zero items",
			paramNames:  []string{"orgName", "id", "validationId"},
			paramValues: []string{org, machine.ID, emptyRunID},
			handler:     NewGetAllMachineValidationRunItemsHandler(dbSession, scp).Handle,
			wantCode:    http.StatusOK,
			wantMethods: []string{
				corev1.Forge_GetMachineValidationRuns_FullMethodName,
				corev1.Forge_FindMachineValidationRunItemIds_FullMethodName,
			},
			checkBody: func(t *testing.T, rec *httptest.ResponseRecorder) {
				var items []model.APIMachineValidationRunItem
				require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &items))
				assert.Empty(t, items)
			},
		},
		{
			desc:        "run items honors ORDER_INDEX_DESC before slicing page",
			query:       url.Values{"orderBy": {"ORDER_INDEX_DESC"}, "pageSize": {"1"}},
			paramNames:  []string{"orgName", "id", "validationId"},
			paramValues: []string{org, machine.ID, ownedRunID},
			handler:     NewGetAllMachineValidationRunItemsHandler(dbSession, scp).Handle,
			wantCode:    http.StatusOK,
			wantMethods: []string{
				corev1.Forge_GetMachineValidationRuns_FullMethodName,
				corev1.Forge_FindMachineValidationRunItemIds_FullMethodName,
				corev1.Forge_FindMachineValidationRunItemsByIds_FullMethodName,
			},
			checkBody: func(t *testing.T, rec *httptest.ResponseRecorder) {
				var items []model.APIMachineValidationRunItem
				require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &items))
				require.Len(t, items, 1)
				assert.Equal(t, item2ID, items[0].RunItemID)
			},
		},
		{
			desc:        "attempts list rejects runItemId belonging to another validationId with 404",
			paramNames:  []string{"orgName", "id", "validationId", "runItemId"},
			paramValues: []string{org, machine.ID, ownedRunID, foreignItemID},
			handler:     NewGetAllMachineValidationAttemptsHandler(dbSession, scp).Handle,
			wantCode:    http.StatusNotFound,
			wantMethods: []string{
				corev1.Forge_GetMachineValidationRuns_FullMethodName,
				corev1.Forge_FindMachineValidationRunItemsByIds_FullMethodName,
			},
		},
		{
			desc:        "attempts list returns 200 with pagination",
			paramNames:  []string{"orgName", "id", "validationId", "runItemId"},
			paramValues: []string{org, machine.ID, ownedRunID, item1ID},
			handler:     NewGetAllMachineValidationAttemptsHandler(dbSession, scp).Handle,
			wantCode:    http.StatusOK,
			wantMethods: []string{
				corev1.Forge_GetMachineValidationRuns_FullMethodName,
				corev1.Forge_FindMachineValidationRunItemsByIds_FullMethodName,
				corev1.Forge_FindMachineValidationAttempts_FullMethodName,
			},
			checkBody: func(t *testing.T, rec *httptest.ResponseRecorder) {
				var attempts []model.APIMachineValidationAttempt
				require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &attempts))
				require.Len(t, attempts, 1)
				assert.Equal(t, attempt1ID, attempts[0].AttemptID)
			},
		},
		{
			desc:        "attempt get rejects attemptId belonging to another runItemId with 404",
			paramNames:  []string{"orgName", "id", "validationId", "runItemId", "attemptId"},
			paramValues: []string{org, machine.ID, ownedRunID, item1ID, foreignAttemptID},
			handler:     NewGetMachineValidationAttemptHandler(dbSession, scp).Handle,
			wantCode:    http.StatusNotFound,
			wantMethods: []string{
				corev1.Forge_GetMachineValidationRuns_FullMethodName,
				corev1.Forge_FindMachineValidationRunItemsByIds_FullMethodName,
				corev1.Forge_GetMachineValidationAttempt_FullMethodName,
			},
		},
		{
			desc:        "attempt get returns 200 for matching attempt",
			paramNames:  []string{"orgName", "id", "validationId", "runItemId", "attemptId"},
			paramValues: []string{org, machine.ID, ownedRunID, item1ID, attempt1ID},
			handler:     NewGetMachineValidationAttemptHandler(dbSession, scp).Handle,
			wantCode:    http.StatusOK,
			wantMethods: []string{
				corev1.Forge_GetMachineValidationRuns_FullMethodName,
				corev1.Forge_FindMachineValidationRunItemsByIds_FullMethodName,
				corev1.Forge_GetMachineValidationAttempt_FullMethodName,
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.desc, func(t *testing.T) {
			*calls = nil
			target := "/"
			if len(tc.query) > 0 {
				target += "?" + tc.query.Encode()
			}
			e := echo.New()
			req := httptest.NewRequest(http.MethodGet, target, nil)
			rec := httptest.NewRecorder()
			c := e.NewContext(req, rec)
			c.SetParamNames(tc.paramNames...)
			c.SetParamValues(tc.paramValues...)
			c.Set("user", adminUser)

			require.NoError(t, tc.handler(c))
			assert.Equal(t, tc.wantCode, rec.Code)

			var gotMethods []string
			for _, call := range *calls {
				gotMethods = append(gotMethods, call.FullMethod)
			}
			assert.Equal(t, tc.wantMethods, gotMethods)
			if tc.checkBody != nil {
				tc.checkBody(t, rec)
			}
		})
	}
}

func TestGetAllMachineValidationRunsHandler_Handle(t *testing.T) {
	dbSession := common.TestInitDB(t)
	t.Cleanup(dbSession.Close)
	common.TestSetupSchema(t, dbSession)

	providerOrg := "site-runs-provider-org"
	providerUser := common.TestBuildUser(t, dbSession, "site-runs-provider-user", providerOrg, []string{authz.ProviderAdminRole})
	provider := common.TestBuildInfrastructureProvider(t, dbSession, "SiteRunsProvider", providerOrg, providerUser)
	site := common.TestBuildSite(t, dbSession, provider, "SiteRunsSite", providerUser)
	_, err := cdbm.NewSiteDAO(dbSession).Update(context.Background(), nil, cdbm.SiteUpdateInput{
		SiteID: site.ID,
		Status: cutil.GetPtr(cdbm.SiteStatusRegistered),
	})
	require.NoError(t, err)

	otherOrg := "site-runs-other-org"
	otherUser := common.TestBuildUser(t, dbSession, "site-runs-other-user", otherOrg, []string{authz.ProviderAdminRole})
	otherProvider := common.TestBuildInfrastructureProvider(t, dbSession, "OtherSiteRunsProvider", otherOrg, otherUser)
	otherSite := common.TestBuildSite(t, dbSession, otherProvider, "OtherSiteRunsSite", otherUser)
	_, err = cdbm.NewSiteDAO(dbSession).Update(context.Background(), nil, cdbm.SiteUpdateInput{
		SiteID: otherSite.ID,
		Status: cutil.GetPtr(cdbm.SiteStatusRegistered),
	})
	require.NoError(t, err)

	privTenantOrg := "site-runs-priv-tenant-org"
	privTenantUser := common.TestBuildUser(t, dbSession, "site-runs-priv-tenant-user", privTenantOrg, []string{authz.TenantAdminRole})
	privTenant := common.TestBuildTenant(t, dbSession, "SiteRunsPrivTenant", privTenantOrg, privTenantUser)
	_ = common.TestBuildTenantAccount(t, dbSession, provider, &privTenant.ID, privTenantOrg, cdbm.TenantAccountStatusReady, providerUser)
	testMachineEnableTenantAccountTargetedInstanceCreation(t, dbSession, provider, privTenant.ID)

	unprivTenantOrg := "site-runs-unpriv-tenant-org"
	unprivTenantUser := common.TestBuildUser(t, dbSession, "site-runs-unpriv-tenant-user", unprivTenantOrg, []string{authz.TenantAdminRole})
	unprivTenant := common.TestBuildTenant(t, dbSession, "SiteRunsUnprivTenant", unprivTenantOrg, unprivTenantUser)
	_ = common.TestBuildTenantAccount(t, dbSession, provider, &unprivTenant.ID, unprivTenantOrg, cdbm.TenantAccountStatusReady, providerUser)

	t1 := time.Date(2026, 8, 3, 20, 0, 0, 0, time.UTC)
	t2 := time.Date(2026, 8, 3, 21, 0, 0, 0, time.UTC)

	siteClient, calls := mockCoreGRPCProxyClient(t, func(req grpcproxy.Request) (proto.Message, error) {
		require.Equal(t, corev1.Forge_GetMachineValidationRuns_FullMethodName, req.FullMethod)
		var coreReq corev1.MachineValidationRunListGetRequest
		require.NoError(t, protojson.Unmarshal(req.RequestJSON, &coreReq))
		assert.Nil(t, coreReq.GetMachineId())
		assert.True(t, coreReq.GetIncludeHistory())
		return &corev1.MachineValidationRunList{
			Runs: []*corev1.MachineValidationRun{
				{
					ValidationId: &corev1.MachineValidationId{Value: "val-older"},
					MachineId:    &corev1.MachineId{Id: "machine-a"},
					StartTime:    timestamppb.New(t1),
					Context:      cutil.GetPtr("Discovery"),
					Status: &corev1.MachineValidationStatus{
						MachineValidationState: &corev1.MachineValidationStatus_Completed{
							Completed: corev1.MachineValidationCompleted_Success,
						},
					},
				},
				{
					ValidationId: &corev1.MachineValidationId{Value: "val-newer-b"},
					MachineId:    &corev1.MachineId{Id: "machine-b"},
					StartTime:    timestamppb.New(t2),
					Context:      cutil.GetPtr("OnDemand"),
					Status: &corev1.MachineValidationStatus{
						MachineValidationState: &corev1.MachineValidationStatus_InProgress{},
					},
				},
				{
					ValidationId: &corev1.MachineValidationId{Value: "val-newer-a"},
					MachineId:    &corev1.MachineId{Id: "machine-a"},
					StartTime:    timestamppb.New(t2),
					Context:      cutil.GetPtr("OnDemand"),
					Status: &corev1.MachineValidationStatus{
						MachineValidationState: &corev1.MachineValidationStatus_Completed{
							Completed: corev1.MachineValidationCompleted_Failed,
						},
					},
				},
			},
		}, nil
	})

	scp := sc.NewClientPool(nil)
	scp.IDClientMap[site.ID.String()] = siteClient
	handler := NewGetAllMachineValidationRunsHandler(dbSession, scp)

	tests := []struct {
		desc       string
		org        string
		user       *cdbm.User
		query      url.Values
		wantCode   int
		wantCalled bool
		wantIDs    []string
		wantTotal  int
	}{
		{
			desc:       "provider admin defaults to START_TIME_DESC with validationID tie-breaker",
			org:        providerOrg,
			user:       providerUser,
			query:      url.Values{"siteId": {site.ID.String()}},
			wantCode:   http.StatusOK,
			wantCalled: true,
			wantIDs:    []string{"val-newer-a", "val-newer-b", "val-older"},
			wantTotal:  3,
		},
		{
			desc:       "privileged tenant can list site validation runs",
			org:        privTenantOrg,
			user:       privTenantUser,
			query:      url.Values{"siteId": {site.ID.String()}},
			wantCode:   http.StatusOK,
			wantCalled: true,
			wantIDs:    []string{"val-newer-a", "val-newer-b", "val-older"},
			wantTotal:  3,
		},
		{
			desc: "filters by machineId, state and context with START_TIME_ASC and pagination",
			org:  providerOrg,
			user: providerUser,
			query: url.Values{
				"siteId":    {site.ID.String()},
				"machineId": {"machine-a"},
				"state":     {"Success", "Failed"},
				"context":   {"Discovery", "OnDemand"},
				"orderBy":   {"START_TIME_ASC"},
				"pageSize":  {"1"},
			},
			wantCode:   http.StatusOK,
			wantCalled: true,
			wantIDs:    []string{"val-older"},
			wantTotal:  2,
		},
		{
			desc:       "unprivileged tenant denied with 403",
			org:        unprivTenantOrg,
			user:       unprivTenantUser,
			query:      url.Values{"siteId": {site.ID.String()}},
			wantCode:   http.StatusForbidden,
			wantCalled: false,
		},
		{
			desc:       "provider admin denied on foreign site with 403",
			org:        providerOrg,
			user:       providerUser,
			query:      url.Values{"siteId": {otherSite.ID.String()}},
			wantCode:   http.StatusForbidden,
			wantCalled: false,
		},
		{
			desc:       "missing siteId rejected with 400",
			org:        providerOrg,
			user:       providerUser,
			query:      url.Values{},
			wantCode:   http.StatusBadRequest,
			wantCalled: false,
		},
		{
			desc:       "unknown query parameter rejected with 400",
			org:        providerOrg,
			user:       providerUser,
			query:      url.Values{"siteId": {site.ID.String()}, "bogus": {"1"}},
			wantCode:   http.StatusBadRequest,
			wantCalled: false,
		},
		{
			desc:       "invalid orderBy rejected with 400",
			org:        providerOrg,
			user:       providerUser,
			query:      url.Values{"siteId": {site.ID.String()}, "orderBy": {"NAME_ASC"}},
			wantCode:   http.StatusBadRequest,
			wantCalled: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.desc, func(t *testing.T) {
			*calls = nil
			target := "/"
			if len(tc.query) > 0 {
				target += "?" + tc.query.Encode()
			}
			e := echo.New()
			req := httptest.NewRequest(http.MethodGet, target, nil)
			rec := httptest.NewRecorder()
			c := e.NewContext(req, rec)
			c.SetParamNames("orgName")
			c.SetParamValues(tc.org)
			c.Set("user", tc.user)

			require.NoError(t, handler.Handle(c))
			assert.Equal(t, tc.wantCode, rec.Code)
			assert.Equal(t, tc.wantCalled, len(*calls) == 1)

			if tc.wantCode == http.StatusOK {
				var got []model.APIMachineValidationRun
				require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
				gotIDs := make([]string, 0, len(got))
				for _, run := range got {
					gotIDs = append(gotIDs, run.ValidationID)
				}
				assert.Equal(t, tc.wantIDs, gotIDs)

				var pageResp pagination.PageResponse
				require.NoError(t, json.Unmarshal([]byte(rec.Header().Get(pagination.ResponseHeaderName)), &pageResp))
				assert.Equal(t, tc.wantTotal, pageResp.Total)
			}
		})
	}
}
