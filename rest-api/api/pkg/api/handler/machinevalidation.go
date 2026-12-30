// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

package handler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sort"
	"strings"

	"github.com/google/uuid"
	"github.com/labstack/echo/v4"
	"github.com/rs/zerolog"
	"go.opentelemetry.io/otel/attribute"
	tclient "go.temporal.io/sdk/client"

	"github.com/NVIDIA/infra-controller/rest-api/api/internal/config"
	"github.com/NVIDIA/infra-controller/rest-api/api/pkg/api/handler/util/common"
	"github.com/NVIDIA/infra-controller/rest-api/api/pkg/api/model"
	"github.com/NVIDIA/infra-controller/rest-api/api/pkg/api/pagination"
	sc "github.com/NVIDIA/infra-controller/rest-api/api/pkg/client/site"
	auth "github.com/NVIDIA/infra-controller/rest-api/auth/pkg/authorization"
	cotel "github.com/NVIDIA/infra-controller/rest-api/common/pkg/otel"
	cutil "github.com/NVIDIA/infra-controller/rest-api/common/pkg/util"
	cdb "github.com/NVIDIA/infra-controller/rest-api/db/pkg/db"
	cdbm "github.com/NVIDIA/infra-controller/rest-api/db/pkg/db/model"
	cdbp "github.com/NVIDIA/infra-controller/rest-api/db/pkg/db/paginator"
	corev1 "github.com/NVIDIA/infra-controller/rest-api/proto/core/gen/v1"
)

const (
	machineValidationTestOrderByFieldVersion = "version"
	machineValidationTestOrderByFieldName    = "name"
	machineValidationTestOrderByVersionDesc  = "VERSION_DESC"

	machineValidationRunOrderByFieldStartTime = "start_time"
	machineValidationRunOrderByStartTimeDesc  = "START_TIME_DESC"

	machineValidationRunItemOrderByFieldOrderIndex = "order_index"
	machineValidationRunItemOrderByOrderIndexAsc   = "ORDER_INDEX_ASC"

	machineValidationAttemptOrderByFieldAttemptNumber = "attempt_number"
	machineValidationAttemptOrderByAttemptNumberAsc   = "ATTEMPT_NUMBER_ASC"
)

func authorizeProviderAdminUser(logger zerolog.Logger, dbUser *cdbm.User, org string) *cutil.APIError {
	if dbUser == nil {
		logger.Error().Msg("invalid User object found in request context")
		return cutil.NewAPIError(http.StatusInternalServerError, "Failed to retrieve current user", nil)
	}
	ok, err := auth.ValidateOrgMembership(dbUser, org)
	if !ok {
		if err != nil {
			logger.Error().Err(err).Msg("error validating org membership for User in request")
		} else {
			logger.Warn().Msg("could not validate org membership for user, access denied")
		}
		return cutil.NewAPIError(http.StatusForbidden, fmt.Sprintf("Failed to validate membership for org: %s", org), nil)
	}
	ok = auth.ValidateUserRoles(dbUser, org, nil, auth.ProviderAdminRole)
	if !ok {
		logger.Warn().Msg("user does not have Provider Admin role, access denied")
		return cutil.NewAPIError(http.StatusForbidden, "User does not have Provider Admin role with org", nil)
	}
	return nil
}

func setPaginationHeader(c echo.Context, logger zerolog.Logger, pageRequest pagination.PageRequest, total int) error {
	pageResponse := pagination.NewPageResponse(*pageRequest.PageNumber, *pageRequest.PageSize, total, pageRequest.OrderByStr)
	pageHeader, err := json.Marshal(pageResponse)
	if err != nil {
		logger.Error().Err(err).Msg("error marshaling pagination response")
		return cutil.NewAPIErrorResponse(c, http.StatusInternalServerError, "Failed to generate pagination response header", nil)
	}
	c.Response().Header().Set(pagination.ResponseHeaderName, string(pageHeader))
	return nil
}

func sortMachineValidationTests(items []model.APIMachineValidationTest, orderBy *cdbp.OrderBy) {
	field := machineValidationTestOrderByFieldVersion
	desc := true
	if orderBy != nil {
		field = orderBy.Field
		desc = orderBy.Order == cdbp.OrderDescending
	}
	sort.Slice(items, func(i, j int) bool {
		var cmp int
		if field == machineValidationTestOrderByFieldName {
			cmp = strings.Compare(items[i].Name, items[j].Name)
			if cmp == 0 {
				cmp = strings.Compare(items[i].TestID, items[j].TestID)
			}
			if cmp == 0 {
				cmp = model.CompareMachineValidationVersion(items[i].Version, items[j].Version)
			}
		} else {
			cmp = model.CompareMachineValidationVersion(items[i].Version, items[j].Version)
			if cmp == 0 {
				cmp = strings.Compare(items[i].TestID, items[j].TestID)
			}
		}
		if desc {
			return cmp > 0
		}
		return cmp < 0
	})
}

func sortMachineValidationRuns(items []model.APIMachineValidationRun, orderBy *cdbp.OrderBy) {
	desc := true
	if orderBy != nil {
		desc = orderBy.Order == cdbp.OrderDescending
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].StartTime.Before(items[j].StartTime) {
			return !desc
		}
		if items[i].StartTime.After(items[j].StartTime) {
			return desc
		}
		return items[i].ValidationID < items[j].ValidationID
	})
}

func sliceBounds(total int, offset int, limit int) (int, int) {
	if offset >= total {
		return total, total
	}
	end := offset + limit
	if end > total {
		end = total
	}
	return offset, end
}

func fetchCoreMachineValidationTestRevision(
	ctx context.Context,
	logger zerolog.Logger,
	stc tclient.Client,
	siteID string,
	testID string,
	version string,
) (*corev1.MachineValidationTest, *cutil.APIError) {
	var getResp corev1.MachineValidationTestsGetResponse
	apiErr := common.ExecuteCoreGRPC(
		ctx,
		stc,
		corev1.Forge_GetMachineValidationTests_FullMethodName,
		&corev1.MachineValidationTestsGetRequest{
			TestId:  cutil.GetPtr(testID),
			Version: cutil.GetPtr(version),
		},
		&getResp,
		siteID,
	)
	if apiErr != nil {
		logAPIError(logger, apiErr, "Failed to retrieve Machine Validation test revision via Core gRPC proxy")
		return nil, apiErr
	}
	tests := getResp.GetTests()
	if len(tests) == 0 {
		return nil, cutil.NewAPIError(http.StatusNotFound, "Could not find Machine Validation test revision", nil)
	}
	if len(tests) > 1 {
		logger.Error().Int("count", len(tests)).Str("test_id", testID).Str("version", version).Msg("unexpected multiple revisions returned for test version")
		return nil, cutil.NewAPIError(http.StatusInternalServerError, "Multiple Machine Validation test revisions found", nil)
	}
	return tests[0], nil
}

// GetAllMachineValidationTestsHandler lists Machine Validation tests and plugin revisions on a Site via Core.
type GetAllMachineValidationTestsHandler struct {
	dbSession *cdb.Session
	scp       *sc.ClientPool
}

// NewGetAllMachineValidationTestsHandler returns a new GetAllMachineValidationTestsHandler.
func NewGetAllMachineValidationTestsHandler(dbSession *cdb.Session, scp *sc.ClientPool) GetAllMachineValidationTestsHandler {
	return GetAllMachineValidationTestsHandler{
		dbSession: dbSession,
		scp:       scp,
	}
}

// Handle godoc
// @Summary Retrieve all Machine Validation tests for a Site
// @Description Retrieve Machine Validation tests and OCI plugin revisions for a Site.
// @Tags Machine
// @Accept json
// @Produce json
// @Security ApiKeyAuth
// @Param org path string true "Name of NGC organization"
// @Param siteId query string true "ID of Site"
// @Param testId query string false "Filter by test ID"
// @Param supportedPlatforms query []string false "Filter by supported platform"
// @Param contexts query []string false "Filter by validation context"
// @Param customTags query []string false "Filter by custom tag"
// @Param isReadOnly query boolean false "Filter by read-only flag"
// @Param isEnabled query boolean false "Filter by enabled state"
// @Param isVerified query boolean false "Filter by verification state"
// @Param pageNumber query integer false "Page number of results returned"
// @Param pageSize query integer false "Number of results per page"
// @Param orderBy query string false "Result ordering" Enums(VERSION_ASC, VERSION_DESC, NAME_ASC, NAME_DESC) default(VERSION_DESC)
// @Success 200 {array} model.APIMachineValidationTest
// @Router /v2/org/{org}/nico/machine/validation/test [get]
func (gamvth GetAllMachineValidationTestsHandler) Handle(c echo.Context) error {
	org, dbUser, ctx, logger, handlerSpan := common.SetupHandler("MachineValidationTest", "GetAll", c)
	if handlerSpan != nil {
		defer handlerSpan.End()
	}

	apiErr := authorizeProviderAdminUser(logger, dbUser, org)
	if apiErr != nil {
		return cutil.NewAPIErrorResponse(c, apiErr.Code, apiErr.Message, apiErr.Data)
	}

	apiRequest := model.APIMachineValidationTestsGetAllRequest{}
	err := common.ValidateKnownQueryParams(c.QueryParams(), apiRequest, pagination.PageRequest{})
	if err != nil {
		return cutil.NewAPIErrorResponse(c, http.StatusBadRequest, err.Error(), nil)
	}
	err = c.Bind(&apiRequest)
	if err != nil {
		return cutil.NewAPIErrorResponse(c, http.StatusBadRequest, "Failed to parse request data, potentially invalid structure", nil)
	}
	err = apiRequest.Validate()
	if err != nil {
		return cutil.NewAPIErrorResponse(c, http.StatusBadRequest, "Error validating Machine Validation test retrieval request data", err)
	}

	pageRequest := pagination.PageRequest{}
	err = c.Bind(&pageRequest)
	if err != nil {
		return cutil.NewAPIErrorResponse(c, http.StatusBadRequest, "Failed to parse request pagination data", nil)
	}
	if pageRequest.OrderByStr == nil {
		pageRequest.OrderByStr = cutil.GetPtr(machineValidationTestOrderByVersionDesc)
	}
	err = pageRequest.Validate([]string{machineValidationTestOrderByFieldVersion, machineValidationTestOrderByFieldName})
	if err != nil {
		return cutil.NewAPIErrorResponse(c, http.StatusBadRequest, "Failed to validate pagination request data", err)
	}

	stc, siteID, apiErr := common.AuthorizeProviderSiteForCore(common.AuthorizeProviderSiteForCoreInput{
		Ctx:       ctx,
		Logger:    logger,
		DBSession: gamvth.dbSession,
		SCP:       gamvth.scp,
		Org:       org,
		User:      dbUser,
		SiteID:    apiRequest.SiteID,
	})
	if apiErr != nil {
		return cutil.NewAPIErrorResponse(c, apiErr.Code, apiErr.Message, apiErr.Data)
	}

	ctx, cancel := context.WithTimeout(ctx, cutil.WorkflowContextTimeout)
	defer cancel()

	var coreResp corev1.MachineValidationTestsGetResponse
	apiErr = common.ExecuteCoreGRPC(
		ctx,
		stc,
		corev1.Forge_GetMachineValidationTests_FullMethodName,
		apiRequest.ToProto(),
		&coreResp,
		siteID,
	)
	if apiErr != nil {
		logAPIError(logger, apiErr, "Failed to retrieve Machine Validation tests via Core gRPC proxy")
		return cutil.NewAPIErrorResponse(c, apiErr.Code, apiErr.Message, nil)
	}

	protoTests := coreResp.GetTests()
	allItems := make([]model.APIMachineValidationTest, 0, len(protoTests))
	for _, protoTest := range protoTests {
		apiTest := model.NewAPIMachineValidationTest(protoTest)
		if apiTest != nil {
			allItems = append(allItems, *apiTest)
		}
	}
	sortMachineValidationTests(allItems, pageRequest.OrderBy)

	total := len(allItems)
	start, end := sliceBounds(total, *pageRequest.Offset, *pageRequest.Limit)
	pageItems := allItems[start:end]

	err = setPaginationHeader(c, logger, pageRequest, total)
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, pageItems)
}

// GetAllMachineValidationTestVersionsHandler lists revisions of one Machine Validation test on a Site via Core.
type GetAllMachineValidationTestVersionsHandler struct {
	dbSession *cdb.Session
	scp       *sc.ClientPool
}

// NewGetAllMachineValidationTestVersionsHandler returns a new GetAllMachineValidationTestVersionsHandler.
func NewGetAllMachineValidationTestVersionsHandler(dbSession *cdb.Session, scp *sc.ClientPool) GetAllMachineValidationTestVersionsHandler {
	return GetAllMachineValidationTestVersionsHandler{
		dbSession: dbSession,
		scp:       scp,
	}
}

// Handle godoc
// @Summary Retrieve all revisions of a Machine Validation test
// @Description Retrieve all revisions of a Machine Validation test on a Site, ordered by revision version.
// @Tags Machine
// @Accept json
// @Produce json
// @Security ApiKeyAuth
// @Param org path string true "Name of NGC organization"
// @Param testId path string true "ID of Machine Validation test"
// @Param siteId query string true "ID of Site"
// @Param isReadOnly query boolean false "Filter by read-only flag"
// @Param isEnabled query boolean false "Filter by enabled state"
// @Param isVerified query boolean false "Filter by verification state"
// @Param pageNumber query integer false "Page number of results returned"
// @Param pageSize query integer false "Number of results per page"
// @Param orderBy query string false "Revision ordering" Enums(VERSION_ASC, VERSION_DESC) default(VERSION_DESC)
// @Success 200 {array} model.APIMachineValidationTest
// @Router /v2/org/{org}/nico/machine/validation/test/{testId}/version [get]
func (gamvtvh GetAllMachineValidationTestVersionsHandler) Handle(c echo.Context) error {
	org, dbUser, ctx, logger, handlerSpan := common.SetupHandler("MachineValidationTestVersion", "GetAll", c)
	if handlerSpan != nil {
		defer handlerSpan.End()
	}

	apiErr := authorizeProviderAdminUser(logger, dbUser, org)
	if apiErr != nil {
		return cutil.NewAPIErrorResponse(c, apiErr.Code, apiErr.Message, apiErr.Data)
	}

	apiRequest := model.APIMachineValidationTestVersionsGetAllRequest{}
	err := common.ValidateKnownQueryParams(c.QueryParams(), apiRequest, pagination.PageRequest{})
	if err != nil {
		return cutil.NewAPIErrorResponse(c, http.StatusBadRequest, err.Error(), nil)
	}
	err = c.Bind(&apiRequest)
	if err != nil {
		return cutil.NewAPIErrorResponse(c, http.StatusBadRequest, "Failed to parse request data, potentially invalid structure", nil)
	}
	apiRequest.TestID = c.Param("testId")
	cotel.SetAttribute(handlerSpan, attribute.String("machine_validation_test_id", apiRequest.TestID))
	err = apiRequest.Validate()
	if err != nil {
		return cutil.NewAPIErrorResponse(c, http.StatusBadRequest, "Error validating Machine Validation test revision retrieval request data", err)
	}

	pageRequest := pagination.PageRequest{}
	err = c.Bind(&pageRequest)
	if err != nil {
		return cutil.NewAPIErrorResponse(c, http.StatusBadRequest, "Failed to parse request pagination data", nil)
	}
	if pageRequest.OrderByStr == nil {
		pageRequest.OrderByStr = cutil.GetPtr(machineValidationTestOrderByVersionDesc)
	}
	err = pageRequest.Validate([]string{machineValidationTestOrderByFieldVersion})
	if err != nil {
		return cutil.NewAPIErrorResponse(c, http.StatusBadRequest, "Failed to validate pagination request data", err)
	}

	stc, siteID, apiErr := common.AuthorizeProviderSiteForCore(common.AuthorizeProviderSiteForCoreInput{
		Ctx:       ctx,
		Logger:    logger,
		DBSession: gamvtvh.dbSession,
		SCP:       gamvtvh.scp,
		Org:       org,
		User:      dbUser,
		SiteID:    apiRequest.SiteID,
	})
	if apiErr != nil {
		return cutil.NewAPIErrorResponse(c, apiErr.Code, apiErr.Message, apiErr.Data)
	}

	ctx, cancel := context.WithTimeout(ctx, cutil.WorkflowContextTimeout)
	defer cancel()

	var coreResp corev1.MachineValidationTestsGetResponse
	apiErr = common.ExecuteCoreGRPC(
		ctx,
		stc,
		corev1.Forge_GetMachineValidationTests_FullMethodName,
		apiRequest.ToProto(),
		&coreResp,
		siteID,
	)
	if apiErr != nil {
		logAPIError(logger, apiErr, "Failed to retrieve Machine Validation test revisions via Core gRPC proxy")
		return cutil.NewAPIErrorResponse(c, apiErr.Code, apiErr.Message, nil)
	}

	protoTests := coreResp.GetTests()
	if len(protoTests) == 0 {
		hasOptionalFilters := apiRequest.IsReadOnly != nil || apiRequest.IsEnabled != nil || apiRequest.IsVerified != nil
		if !hasOptionalFilters {
			return cutil.NewAPIErrorResponse(c, http.StatusNotFound, "Could not find Machine Validation test", nil)
		}
		var unfilteredResp corev1.MachineValidationTestsGetResponse
		apiErr = common.ExecuteCoreGRPC(
			ctx,
			stc,
			corev1.Forge_GetMachineValidationTests_FullMethodName,
			&corev1.MachineValidationTestsGetRequest{TestId: cutil.GetPtr(apiRequest.TestID)},
			&unfilteredResp,
			siteID,
		)
		if apiErr != nil {
			logAPIError(logger, apiErr, "Failed to verify Machine Validation test existence via Core gRPC proxy")
			return cutil.NewAPIErrorResponse(c, apiErr.Code, apiErr.Message, nil)
		}
		if len(unfilteredResp.GetTests()) == 0 {
			return cutil.NewAPIErrorResponse(c, http.StatusNotFound, "Could not find Machine Validation test", nil)
		}
	}

	allItems := make([]model.APIMachineValidationTest, 0, len(protoTests))
	for _, protoTest := range protoTests {
		apiTest := model.NewAPIMachineValidationTest(protoTest)
		if apiTest != nil {
			allItems = append(allItems, *apiTest)
		}
	}
	sortMachineValidationTests(allItems, pageRequest.OrderBy)

	total := len(allItems)
	start, end := sliceBounds(total, *pageRequest.Offset, *pageRequest.Limit)
	pageItems := allItems[start:end]

	err = setPaginationHeader(c, logger, pageRequest, total)
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, pageItems)
}

// GetMachineValidationTestHandler retrieves one Machine Validation test revision on a Site via Core.
type GetMachineValidationTestHandler struct {
	dbSession *cdb.Session
	scp       *sc.ClientPool
}

// NewGetMachineValidationTestHandler returns a new GetMachineValidationTestHandler.
func NewGetMachineValidationTestHandler(dbSession *cdb.Session, scp *sc.ClientPool) GetMachineValidationTestHandler {
	return GetMachineValidationTestHandler{
		dbSession: dbSession,
		scp:       scp,
	}
}

// Handle godoc
// @Summary Retrieve a Machine Validation test revision
// @Description Retrieve one Machine Validation test or OCI plugin revision by test ID and version.
// @Tags Machine
// @Accept json
// @Produce json
// @Security ApiKeyAuth
// @Param org path string true "Name of NGC organization"
// @Param testId path string true "ID of Machine Validation test"
// @Param version path string true "Version of Machine Validation test"
// @Param siteId query string true "ID of Site"
// @Success 200 {object} model.APIMachineValidationTest
// @Router /v2/org/{org}/nico/machine/validation/test/{testId}/version/{version} [get]
func (gmvth GetMachineValidationTestHandler) Handle(c echo.Context) error {
	org, dbUser, ctx, logger, handlerSpan := common.SetupHandler("MachineValidationTest", "Get", c)
	if handlerSpan != nil {
		defer handlerSpan.End()
	}

	apiErr := authorizeProviderAdminUser(logger, dbUser, org)
	if apiErr != nil {
		return cutil.NewAPIErrorResponse(c, apiErr.Code, apiErr.Message, apiErr.Data)
	}

	apiRequest := model.APIMachineValidationTestGetRequest{}
	err := common.ValidateKnownQueryParams(c.QueryParams(), apiRequest)
	if err != nil {
		return cutil.NewAPIErrorResponse(c, http.StatusBadRequest, err.Error(), nil)
	}
	err = c.Bind(&apiRequest)
	if err != nil {
		return cutil.NewAPIErrorResponse(c, http.StatusBadRequest, "Failed to parse request data, potentially invalid structure", nil)
	}
	apiRequest.TestID = c.Param("testId")
	apiRequest.Version = c.Param("version")
	cotel.SetAttribute(handlerSpan, attribute.String("machine_validation_test_id", apiRequest.TestID))
	cotel.SetAttribute(handlerSpan, attribute.String("machine_validation_test_version", apiRequest.Version))
	err = apiRequest.Validate()
	if err != nil {
		return cutil.NewAPIErrorResponse(c, http.StatusBadRequest, "Error validating Machine Validation test retrieval request data", err)
	}

	stc, siteID, apiErr := common.AuthorizeProviderSiteForCore(common.AuthorizeProviderSiteForCoreInput{
		Ctx:       ctx,
		Logger:    logger,
		DBSession: gmvth.dbSession,
		SCP:       gmvth.scp,
		Org:       org,
		User:      dbUser,
		SiteID:    apiRequest.SiteID,
	})
	if apiErr != nil {
		return cutil.NewAPIErrorResponse(c, apiErr.Code, apiErr.Message, apiErr.Data)
	}

	ctx, cancel := context.WithTimeout(ctx, cutil.WorkflowContextTimeout)
	defer cancel()

	protoTest, apiErr := fetchCoreMachineValidationTestRevision(ctx, logger, stc, siteID, apiRequest.TestID, apiRequest.Version)
	if apiErr != nil {
		return cutil.NewAPIErrorResponse(c, apiErr.Code, apiErr.Message, nil)
	}

	return c.JSON(http.StatusOK, model.NewAPIMachineValidationTest(protoTest))
}

// CreateMachineValidationTestHandler creates an immutable Machine Validation OCI plugin revision on a Site via Core.
type CreateMachineValidationTestHandler struct {
	dbSession *cdb.Session
	scp       *sc.ClientPool
}

// NewCreateMachineValidationTestHandler returns a new CreateMachineValidationTestHandler.
func NewCreateMachineValidationTestHandler(dbSession *cdb.Session, scp *sc.ClientPool) CreateMachineValidationTestHandler {
	return CreateMachineValidationTestHandler{
		dbSession: dbSession,
		scp:       scp,
	}
}

// Handle godoc
// @Summary Create a Machine Validation plugin revision
// @Description Create an immutable OCI plugin revision for Machine Validation on a Site. New revisions start unverified and disabled.
// @Tags Machine
// @Accept json
// @Produce json
// @Security ApiKeyAuth
// @Param org path string true "Name of NGC organization"
// @Param message body model.APIMachineValidationTestCreateRequest true "Machine Validation plugin revision creation request"
// @Success 201 {object} model.APIMachineValidationTest
// @Router /v2/org/{org}/nico/machine/validation/test [post]
func (cmvth CreateMachineValidationTestHandler) Handle(c echo.Context) error {
	org, dbUser, ctx, logger, handlerSpan := common.SetupHandler("MachineValidationTest", "Create", c)
	if handlerSpan != nil {
		defer handlerSpan.End()
	}

	apiErr := authorizeProviderAdminUser(logger, dbUser, org)
	if apiErr != nil {
		return cutil.NewAPIErrorResponse(c, apiErr.Code, apiErr.Message, apiErr.Data)
	}

	apiRequest := model.APIMachineValidationTestCreateRequest{}
	err := c.Bind(&apiRequest)
	if err != nil {
		return cutil.NewAPIErrorResponse(c, http.StatusBadRequest, "Failed to parse request data, potentially invalid structure", nil)
	}
	err = apiRequest.Validate()
	if err != nil {
		return cutil.NewAPIErrorResponse(c, http.StatusBadRequest, "Error validating Machine Validation test creation request data", err)
	}

	stc, siteID, apiErr := common.AuthorizeProviderSiteForCore(common.AuthorizeProviderSiteForCoreInput{
		Ctx:       ctx,
		Logger:    logger,
		DBSession: cmvth.dbSession,
		SCP:       cmvth.scp,
		Org:       org,
		User:      dbUser,
		SiteID:    apiRequest.SiteID,
	})
	if apiErr != nil {
		return cutil.NewAPIErrorResponse(c, apiErr.Code, apiErr.Message, apiErr.Data)
	}

	ctx, cancel := context.WithTimeout(ctx, cutil.WorkflowContextTimeout)
	defer cancel()

	var addResp corev1.MachineValidationTestAddUpdateResponse
	apiErr = common.ExecuteCoreGRPC(
		ctx,
		stc,
		corev1.Forge_AddMachineValidationTest_FullMethodName,
		apiRequest.ToProto(),
		&addResp,
		siteID,
	)
	if apiErr != nil {
		logAPIError(logger, apiErr, "Failed to create Machine Validation plugin revision via Core gRPC proxy")
		return cutil.NewAPIErrorResponse(c, apiErr.Code, apiErr.Message, nil)
	}

	createdTest, apiErr := fetchCoreMachineValidationTestRevision(ctx, logger, stc, siteID, addResp.GetTestId(), addResp.GetVersion())
	if apiErr != nil {
		return cutil.NewAPIErrorResponse(c, apiErr.Code, apiErr.Message, nil)
	}

	return c.JSON(http.StatusCreated, model.NewAPIMachineValidationTest(createdTest))
}

// UpdateMachineValidationTestHandler enables or disables a Machine Validation test revision on a Site via Core.
type UpdateMachineValidationTestHandler struct {
	dbSession *cdb.Session
	scp       *sc.ClientPool
}

// NewUpdateMachineValidationTestHandler returns a new UpdateMachineValidationTestHandler.
func NewUpdateMachineValidationTestHandler(dbSession *cdb.Session, scp *sc.ClientPool) UpdateMachineValidationTestHandler {
	return UpdateMachineValidationTestHandler{
		dbSession: dbSession,
		scp:       scp,
	}
}

// Handle godoc
// @Summary Enable or disable a Machine Validation test revision
// @Description Enable or disable one Machine Validation test or OCI plugin revision. Enabling a plugin revision requires verification and, when full host access is requested, full-host approval.
// @Tags Machine
// @Accept json
// @Produce json
// @Security ApiKeyAuth
// @Param org path string true "Name of NGC organization"
// @Param testId path string true "ID of Machine Validation test"
// @Param version path string true "Version of Machine Validation test"
// @Param message body model.APIMachineValidationTestUpdateRequest true "Machine Validation test enablement update request"
// @Success 200 {object} model.APIMachineValidationTest
// @Router /v2/org/{org}/nico/machine/validation/test/{testId}/version/{version} [patch]
func (umvth UpdateMachineValidationTestHandler) Handle(c echo.Context) error {
	org, dbUser, ctx, logger, handlerSpan := common.SetupHandler("MachineValidationTest", "Update", c)
	if handlerSpan != nil {
		defer handlerSpan.End()
	}

	apiErr := authorizeProviderAdminUser(logger, dbUser, org)
	if apiErr != nil {
		return cutil.NewAPIErrorResponse(c, apiErr.Code, apiErr.Message, apiErr.Data)
	}

	apiRequest := model.APIMachineValidationTestUpdateRequest{}
	err := c.Bind(&apiRequest)
	if err != nil {
		return cutil.NewAPIErrorResponse(c, http.StatusBadRequest, "Failed to parse request data, potentially invalid structure", nil)
	}
	apiRequest.TestID = c.Param("testId")
	apiRequest.Version = c.Param("version")
	cotel.SetAttribute(handlerSpan, attribute.String("machine_validation_test_id", apiRequest.TestID))
	cotel.SetAttribute(handlerSpan, attribute.String("machine_validation_test_version", apiRequest.Version))
	err = apiRequest.Validate()
	if err != nil {
		return cutil.NewAPIErrorResponse(c, http.StatusBadRequest, "Error validating Machine Validation test update request data", err)
	}

	stc, siteID, apiErr := common.AuthorizeProviderSiteForCore(common.AuthorizeProviderSiteForCoreInput{
		Ctx:       ctx,
		Logger:    logger,
		DBSession: umvth.dbSession,
		SCP:       umvth.scp,
		Org:       org,
		User:      dbUser,
		SiteID:    apiRequest.SiteID,
	})
	if apiErr != nil {
		return cutil.NewAPIErrorResponse(c, apiErr.Code, apiErr.Message, apiErr.Data)
	}

	ctx, cancel := context.WithTimeout(ctx, cutil.WorkflowContextTimeout)
	defer cancel()

	var enableResp corev1.MachineValidationTestEnableDisableTestResponse
	apiErr = common.ExecuteCoreGRPC(
		ctx,
		stc,
		corev1.Forge_MachineValidationTestEnableDisableTest_FullMethodName,
		apiRequest.ToProto(),
		&enableResp,
		siteID,
	)
	if apiErr != nil {
		logAPIError(logger, apiErr, "Failed to update Machine Validation test enablement via Core gRPC proxy")
		return cutil.NewAPIErrorResponse(c, apiErr.Code, apiErr.Message, nil)
	}

	updatedTest, apiErr := fetchCoreMachineValidationTestRevision(ctx, logger, stc, siteID, apiRequest.TestID, apiRequest.Version)
	if apiErr != nil {
		return cutil.NewAPIErrorResponse(c, apiErr.Code, apiErr.Message, nil)
	}

	return c.JSON(http.StatusOK, model.NewAPIMachineValidationTest(updatedTest))
}

// VerifyMachineValidationTestHandler marks a Machine Validation test revision as verified on a Site via Core.
type VerifyMachineValidationTestHandler struct {
	dbSession *cdb.Session
	scp       *sc.ClientPool
}

// NewVerifyMachineValidationTestHandler returns a new VerifyMachineValidationTestHandler.
func NewVerifyMachineValidationTestHandler(dbSession *cdb.Session, scp *sc.ClientPool) VerifyMachineValidationTestHandler {
	return VerifyMachineValidationTestHandler{
		dbSession: dbSession,
		scp:       scp,
	}
}

// Handle godoc
// @Summary Verify a Machine Validation test revision
// @Description Mark one immutable Machine Validation test or OCI plugin revision as verified on a Site.
// @Tags Machine
// @Accept json
// @Produce json
// @Security ApiKeyAuth
// @Param org path string true "Name of NGC organization"
// @Param testId path string true "ID of Machine Validation test"
// @Param version path string true "Version of Machine Validation test"
// @Param message body model.APIMachineValidationTestActionRequest true "Machine Validation test verification request"
// @Success 200 {object} model.APIMachineValidationTest
// @Router /v2/org/{org}/nico/machine/validation/test/{testId}/version/{version}/verify [post]
func (vmvth VerifyMachineValidationTestHandler) Handle(c echo.Context) error {
	org, dbUser, ctx, logger, handlerSpan := common.SetupHandler("MachineValidationTest", "Verify", c)
	if handlerSpan != nil {
		defer handlerSpan.End()
	}

	apiErr := authorizeProviderAdminUser(logger, dbUser, org)
	if apiErr != nil {
		return cutil.NewAPIErrorResponse(c, apiErr.Code, apiErr.Message, apiErr.Data)
	}

	apiRequest := model.APIMachineValidationTestActionRequest{}
	err := c.Bind(&apiRequest)
	if err != nil {
		return cutil.NewAPIErrorResponse(c, http.StatusBadRequest, "Failed to parse request data, potentially invalid structure", nil)
	}
	apiRequest.TestID = c.Param("testId")
	apiRequest.Version = c.Param("version")
	cotel.SetAttribute(handlerSpan, attribute.String("machine_validation_test_id", apiRequest.TestID))
	cotel.SetAttribute(handlerSpan, attribute.String("machine_validation_test_version", apiRequest.Version))
	err = apiRequest.Validate()
	if err != nil {
		return cutil.NewAPIErrorResponse(c, http.StatusBadRequest, "Error validating Machine Validation test verification request data", err)
	}

	stc, siteID, apiErr := common.AuthorizeProviderSiteForCore(common.AuthorizeProviderSiteForCoreInput{
		Ctx:       ctx,
		Logger:    logger,
		DBSession: vmvth.dbSession,
		SCP:       vmvth.scp,
		Org:       org,
		User:      dbUser,
		SiteID:    apiRequest.SiteID,
	})
	if apiErr != nil {
		return cutil.NewAPIErrorResponse(c, apiErr.Code, apiErr.Message, apiErr.Data)
	}

	ctx, cancel := context.WithTimeout(ctx, cutil.WorkflowContextTimeout)
	defer cancel()

	var verifyResp corev1.MachineValidationTestVerfiedResponse
	apiErr = common.ExecuteCoreGRPC(
		ctx,
		stc,
		corev1.Forge_MachineValidationTestVerfied_FullMethodName,
		apiRequest.ToVerifyProto(),
		&verifyResp,
		siteID,
	)
	if apiErr != nil {
		logAPIError(logger, apiErr, "Failed to verify Machine Validation test revision via Core gRPC proxy")
		return cutil.NewAPIErrorResponse(c, apiErr.Code, apiErr.Message, nil)
	}

	verifiedTest, apiErr := fetchCoreMachineValidationTestRevision(ctx, logger, stc, siteID, apiRequest.TestID, apiRequest.Version)
	if apiErr != nil {
		return cutil.NewAPIErrorResponse(c, apiErr.Code, apiErr.Message, nil)
	}

	return c.JSON(http.StatusOK, model.NewAPIMachineValidationTest(verifiedTest))
}

// ApproveMachineValidationTestFullHostHandler approves full host access for one plugin revision via Core.
type ApproveMachineValidationTestFullHostHandler struct {
	dbSession *cdb.Session
	scp       *sc.ClientPool
}

// NewApproveMachineValidationTestFullHostHandler returns a new ApproveMachineValidationTestFullHostHandler.
func NewApproveMachineValidationTestFullHostHandler(dbSession *cdb.Session, scp *sc.ClientPool) ApproveMachineValidationTestFullHostHandler {
	return ApproveMachineValidationTestFullHostHandler{
		dbSession: dbSession,
		scp:       scp,
	}
}

// Handle godoc
// @Summary Approve full host access for a Machine Validation plugin revision
// @Description Approve the writable host-root mount for one immutable OCI plugin revision that requests full host access.
// @Tags Machine
// @Accept json
// @Produce json
// @Security ApiKeyAuth
// @Param org path string true "Name of NGC organization"
// @Param testId path string true "ID of Machine Validation test"
// @Param version path string true "Version of Machine Validation test"
// @Param message body model.APIMachineValidationTestActionRequest true "Machine Validation plugin full-host approval request"
// @Success 200 {object} model.APIMachineValidationTest
// @Router /v2/org/{org}/nico/machine/validation/test/{testId}/version/{version}/approve-full-host [post]
func (amvtfhh ApproveMachineValidationTestFullHostHandler) Handle(c echo.Context) error {
	org, dbUser, ctx, logger, handlerSpan := common.SetupHandler("MachineValidationTest", "ApproveFullHost", c)
	if handlerSpan != nil {
		defer handlerSpan.End()
	}

	apiErr := authorizeProviderAdminUser(logger, dbUser, org)
	if apiErr != nil {
		return cutil.NewAPIErrorResponse(c, apiErr.Code, apiErr.Message, apiErr.Data)
	}

	apiRequest := model.APIMachineValidationTestActionRequest{}
	err := c.Bind(&apiRequest)
	if err != nil {
		return cutil.NewAPIErrorResponse(c, http.StatusBadRequest, "Failed to parse request data, potentially invalid structure", nil)
	}
	apiRequest.TestID = c.Param("testId")
	apiRequest.Version = c.Param("version")
	cotel.SetAttribute(handlerSpan, attribute.String("machine_validation_test_id", apiRequest.TestID))
	cotel.SetAttribute(handlerSpan, attribute.String("machine_validation_test_version", apiRequest.Version))
	err = apiRequest.Validate()
	if err != nil {
		return cutil.NewAPIErrorResponse(c, http.StatusBadRequest, "Error validating Machine Validation plugin full-host approval request data", err)
	}

	stc, siteID, apiErr := common.AuthorizeProviderSiteForCore(common.AuthorizeProviderSiteForCoreInput{
		Ctx:       ctx,
		Logger:    logger,
		DBSession: amvtfhh.dbSession,
		SCP:       amvtfhh.scp,
		Org:       org,
		User:      dbUser,
		SiteID:    apiRequest.SiteID,
	})
	if apiErr != nil {
		return cutil.NewAPIErrorResponse(c, apiErr.Code, apiErr.Message, apiErr.Data)
	}

	ctx, cancel := context.WithTimeout(ctx, cutil.WorkflowContextTimeout)
	defer cancel()

	var approveResp corev1.MachineValidationTestFullHostApprovalResponse
	apiErr = common.ExecuteCoreGRPC(
		ctx,
		stc,
		corev1.Forge_MachineValidationTestApproveFullHost_FullMethodName,
		apiRequest.ToApproveFullHostProto(),
		&approveResp,
		siteID,
	)
	if apiErr != nil {
		logAPIError(logger, apiErr, "Failed to approve full host access for Machine Validation plugin revision via Core gRPC proxy")
		return cutil.NewAPIErrorResponse(c, apiErr.Code, apiErr.Message, nil)
	}

	approvedTest, apiErr := fetchCoreMachineValidationTestRevision(ctx, logger, stc, siteID, apiRequest.TestID, apiRequest.Version)
	if apiErr != nil {
		return cutil.NewAPIErrorResponse(c, apiErr.Code, apiErr.Message, nil)
	}

	return c.JSON(http.StatusOK, model.NewAPIMachineValidationTest(approvedTest))
}

// ~~~~~ Deprecated Site-Scoped Test Handlers ~~~~~ //

// LegacyGetAllMachineValidationTestHandler serves the deprecated Site-scoped test list route.
type LegacyGetAllMachineValidationTestHandler struct {
	dbSession *cdb.Session
	scp       *sc.ClientPool
}

// NewLegacyGetAllMachineValidationTestHandler returns a new LegacyGetAllMachineValidationTestHandler.
func NewLegacyGetAllMachineValidationTestHandler(dbSession *cdb.Session, scp *sc.ClientPool) LegacyGetAllMachineValidationTestHandler {
	return LegacyGetAllMachineValidationTestHandler{
		dbSession: dbSession,
		scp:       scp,
	}
}

// Handle serves GET /site/:siteID/machine-validation/test via the Core gRPC proxy.
func (handler LegacyGetAllMachineValidationTestHandler) Handle(c echo.Context) error {
	org, dbUser, ctx, logger, handlerSpan := common.SetupHandler("MachineValidationTest", "GetAll", c)
	if handlerSpan != nil {
		defer handlerSpan.End()
	}

	apiErr := authorizeProviderAdminUser(logger, dbUser, org)
	if apiErr != nil {
		return cutil.NewAPIErrorResponse(c, apiErr.Code, apiErr.Message, apiErr.Data)
	}
	siteID := c.Param("siteID")

	filter := model.APILegacyMachineValidationTestsFilter{}
	err := c.Bind(&filter)
	if err != nil {
		logger.Warn().Err(err).Msg("error binding query data into API model")
		return cutil.NewAPIErrorResponse(c, http.StatusBadRequest, "Failed to parse query data, potentially invalid structure", nil)
	}

	ip, err := common.GetInfrastructureProviderForOrg(ctx, nil, handler.dbSession, org)
	if err != nil {
		logger.Warn().Err(err).Msg("error getting infrastructure provider for org")
		return cutil.NewAPIErrorResponse(c, http.StatusBadRequest, "Failed to retrieve Infrastructure Provider for org", nil)
	}

	site, err := common.GetSiteFromIDString(ctx, nil, siteID, handler.dbSession)
	if err != nil {
		logger.Warn().Err(err).Str("Site ID", siteID).Msg("error getting site from request")
		return cutil.NewAPIErrorResponse(c, http.StatusBadRequest, "Error retrieving Site in request", nil)
	}
	if site.InfrastructureProviderID != ip.ID {
		return cutil.NewAPIErrorResponse(c, http.StatusBadRequest, "Site specified in request doesn't belong to current org's Provider", nil)
	}

	stc, apiErr := common.GetRegisteredSiteClient(logger, handler.scp, site)
	if apiErr != nil {
		return cutil.NewAPIErrorResponse(c, apiErr.Code, apiErr.Message, apiErr.Data)
	}

	ctx, cancel := context.WithTimeout(ctx, cutil.WorkflowContextTimeout)
	defer cancel()

	var getProtoResponse corev1.MachineValidationTestsGetResponse
	apiErr = common.ExecuteCoreGRPC(
		ctx,
		stc,
		corev1.Forge_GetMachineValidationTests_FullMethodName,
		filter.ToProto(),
		&getProtoResponse,
		site.ID.String(),
	)
	if apiErr != nil {
		logAPIError(logger, apiErr, "Failed to retrieve Machine Validation tests via Core gRPC proxy")
		return cutil.NewAPIErrorResponse(c, apiErr.Code, apiErr.Message, nil)
	}

	response := make([]*model.APIMachineValidationTest, 0, len(getProtoResponse.GetTests()))
	for _, proto := range getProtoResponse.GetTests() {
		response = append(response, model.NewAPIMachineValidationTest(proto))
	}
	return c.JSON(http.StatusOK, response)
}

// LegacyGetMachineValidationTestHandler serves the deprecated Site-scoped single test route.
type LegacyGetMachineValidationTestHandler struct {
	dbSession *cdb.Session
	scp       *sc.ClientPool
}

// NewLegacyGetMachineValidationTestHandler returns a new LegacyGetMachineValidationTestHandler.
func NewLegacyGetMachineValidationTestHandler(dbSession *cdb.Session, scp *sc.ClientPool) LegacyGetMachineValidationTestHandler {
	return LegacyGetMachineValidationTestHandler{
		dbSession: dbSession,
		scp:       scp,
	}
}

// Handle serves GET /site/:siteID/machine-validation/test/:id/version/:version via the Core gRPC proxy.
func (handler LegacyGetMachineValidationTestHandler) Handle(c echo.Context) error {
	org, dbUser, ctx, logger, handlerSpan := common.SetupHandler("MachineValidationTest", "Get", c)
	if handlerSpan != nil {
		defer handlerSpan.End()
	}

	apiErr := authorizeProviderAdminUser(logger, dbUser, org)
	if apiErr != nil {
		return cutil.NewAPIErrorResponse(c, apiErr.Code, apiErr.Message, apiErr.Data)
	}
	siteID := c.Param("siteID")

	testID := c.Param("id")
	cotel.SetAttribute(handlerSpan, attribute.String("machine_validation_test_id", testID))
	testVersion := c.Param("version")
	cotel.SetAttribute(handlerSpan, attribute.String("machine_validation_test_version", testVersion))

	ip, err := common.GetInfrastructureProviderForOrg(ctx, nil, handler.dbSession, org)
	if err != nil {
		logger.Warn().Err(err).Msg("error getting infrastructure provider for org")
		return cutil.NewAPIErrorResponse(c, http.StatusBadRequest, "Failed to retrieve Infrastructure Provider for org", nil)
	}

	site, err := common.GetSiteFromIDString(ctx, nil, siteID, handler.dbSession)
	if err != nil {
		logger.Warn().Err(err).Str("Site ID", siteID).Msg("error getting site from request")
		return cutil.NewAPIErrorResponse(c, http.StatusBadRequest, "Error retrieving Site in request", nil)
	}
	if site.InfrastructureProviderID != ip.ID {
		return cutil.NewAPIErrorResponse(c, http.StatusBadRequest, "Site specified in request doesn't belong to current org's Provider", nil)
	}

	stc, apiErr := common.GetRegisteredSiteClient(logger, handler.scp, site)
	if apiErr != nil {
		return cutil.NewAPIErrorResponse(c, apiErr.Code, apiErr.Message, apiErr.Data)
	}

	ctx, cancel := context.WithTimeout(ctx, cutil.WorkflowContextTimeout)
	defer cancel()

	protoTest, apiErr := fetchCoreMachineValidationTestRevision(ctx, logger, stc, site.ID.String(), testID, testVersion)
	if apiErr != nil {
		return cutil.NewAPIErrorResponse(c, apiErr.Code, apiErr.Message, nil)
	}

	return c.JSON(http.StatusOK, model.NewAPIMachineValidationTest(protoTest))
}

func getMachineForValidation(ctx context.Context, logger zerolog.Logger, dbSession *cdb.Session, provider *cdbm.InfrastructureProvider, machineID string) (*cdbm.Machine, *cutil.APIError) {
	machine, err := cdbm.NewMachineDAO(dbSession).GetByID(ctx, nil, machineID, []string{cdbm.SiteRelationName}, false)
	if err != nil {
		if errors.Is(err, cdb.ErrDoesNotExist) {
			return nil, cutil.NewAPIError(http.StatusNotFound, "Could not find Machine with specified ID", nil)
		}
		logger.Error().Err(err).Msg("failed to retrieve Machine details from DB")
		return nil, cutil.NewAPIError(http.StatusInternalServerError, "Failed to retrieve Machine details, DB error", nil)
	}

	if machine.InfrastructureProviderID != provider.ID {
		logger.Error().Msg("Machine doesn't belong to org's Infrastructure provider")
		return nil, cutil.NewAPIError(http.StatusNotFound, "Could not find Machine with specified ID", nil)
	}

	if machine.Site == nil {
		logger.Error().Msg("Related Site was not returned for Machine DB entity")
		return nil, cutil.NewAPIError(http.StatusInternalServerError, "Failed to retrieve Site details for Machine, DB error", nil)
	}

	return machine, nil
}

// CreateMachineValidationRunHandler creates an on-demand validation run for a Machine.
type CreateMachineValidationRunHandler struct {
	dbSession *cdb.Session
	scp       *sc.ClientPool
}

// NewCreateMachineValidationRunHandler returns a new CreateMachineValidationRunHandler.
func NewCreateMachineValidationRunHandler(dbSession *cdb.Session, scp *sc.ClientPool, _ *config.Config) CreateMachineValidationRunHandler {
	return CreateMachineValidationRunHandler{
		dbSession: dbSession,
		scp:       scp,
	}
}

// Handle godoc
// @Summary Create an on-demand Machine validation run
// @Description Create an on-demand validation run for a Machine.
// @Tags machine
// @Accept json
// @Produce json
// @Security ApiKeyAuth
// @Param org path string true "Name of NGC organization"
// @Param machineId path string true "ID of Machine"
// @Param request body model.APIMachineValidationRunCreateRequest false "On-demand Machine validation options"
// @Success 202 {object} model.APIMachineValidationRun
// @Router /v2/org/{org}/nico/machine/{machineId}/validation/run [post]
func (h CreateMachineValidationRunHandler) Handle(c echo.Context) error {
	org, dbUser, ctx, logger, handlerSpan := common.SetupHandler("MachineValidationRun", "Create", c)
	if handlerSpan != nil {
		defer handlerSpan.End()
	}

	if dbUser == nil {
		logger.Error().Msg("Invalid User object found in request context")
		return cutil.NewAPIErrorResponse(c, http.StatusInternalServerError, "Failed to retrieve current user", nil)
	}

	ok, err := auth.ValidateOrgMembership(dbUser, org)
	if !ok {
		if err != nil {
			logger.Error().Err(err).Msg("Error validating org membership for User in request")
		} else {
			logger.Warn().Msg("Could not validate org membership for user, access denied")
		}
		return cutil.NewAPIErrorResponse(c, http.StatusForbidden, fmt.Sprintf("Failed to validate membership for org: %s", org), nil)
	}

	if !auth.ValidateUserRoles(dbUser, org, nil, auth.ProviderAdminRole) {
		logger.Warn().Msg("user does not have Provider Admin role, access denied")
		return cutil.NewAPIErrorResponse(c, http.StatusForbidden, "User does not have Provider Admin role with org", nil)
	}

	machineID := c.Param("id")
	if machineID == "" {
		return cutil.NewAPIErrorResponse(c, http.StatusBadRequest, "Machine ID was not specified in URL", nil)
	}

	apiRequest := model.APIMachineValidationRunCreateRequest{}
	if err := c.Bind(&apiRequest); err != nil {
		return cutil.NewAPIErrorResponse(c, http.StatusBadRequest, "Failed to parse request data, potentially invalid structure", nil)
	}

	if err := apiRequest.Validate(); err != nil {
		logger.Warn().Err(err).Msg("Error validating Machine Validation Run creation request data")
		return cutil.NewAPIErrorResponse(c, http.StatusBadRequest, "Error validating Machine Validation Run creation request data", err)
	}

	provider, err := common.GetInfrastructureProviderForOrg(ctx, nil, h.dbSession, org)
	if err != nil {
		logger.Warn().Err(err).Msg("error getting infrastructure provider for org")
		return cutil.NewAPIErrorResponse(c, http.StatusBadRequest, "Failed to retrieve Infrastructure Provider for org", nil)
	}

	machine, apiError := getMachineForValidation(ctx, logger, h.dbSession, provider, machineID)
	if apiError != nil {
		return cutil.NewAPIErrorResponse(c, apiError.Code, apiError.Message, apiError.Data)
	}

	if machine.IsMissingOnSite {
		logger.Error().Msg("Machine is missing on site, unable to start on-demand validation")
		return cutil.NewAPIErrorResponse(c, http.StatusBadRequest, "Machine is missing on site, unable to start on-demand validation", nil)
	}

	site := machine.Site
	if site.Status != cdbm.SiteStatusRegistered {
		logger.Warn().Msg("Site specified in request data is not in Registered state")
		return cutil.NewAPIErrorResponse(c, http.StatusBadRequest, "Site specified in request data is not in Registered state, cannot execute admin operation", nil)
	}

	siteClient, err := h.scp.GetClientByID(site.ID)
	if err != nil {
		logger.Error().Err(err).Msg("failed to retrieve Temporal client for Site")
		return cutil.NewAPIErrorResponse(c, http.StatusInternalServerError, "Failed to retrieve workflow client for Site", nil)
	}

	logger.Info().Str("machine_id", machineID).Str("site_id", site.ID.String()).Msg("Starting on-demand Machine validation via Core gRPC proxy")

	coreResponse := &corev1.MachineValidationOnDemandResponse{}
	apiError = common.ExecuteCoreGRPC(
		ctx,
		siteClient,
		corev1.Forge_OnDemandMachineValidation_FullMethodName,
		apiRequest.ToProto(machineID),
		coreResponse,
		site.ID.String(),
	)
	if apiError != nil {
		logAPIError(logger, apiError, "Failed to start on-demand Machine validation via Core gRPC proxy")
		return cutil.NewAPIErrorResponse(c, apiError.Code, apiError.Message, nil)
	}

	return c.JSON(http.StatusAccepted, model.NewAPIMachineValidationRunFromOnDemandResponse(coreResponse))
}

func resolveMachineValidationTarget(ctx context.Context, c echo.Context, logger zerolog.Logger, dbSession *cdb.Session, provider *cdbm.InfrastructureProvider) (string, *cdbm.Site, *cutil.APIError) {
	machineID := c.Param("id")
	if machineID != "" {
		machine, apiError := getMachineForValidation(ctx, logger, dbSession, provider, machineID)
		if apiError != nil {
			return machineID, nil, apiError
		}
		return machineID, machine.Site, nil
	}

	machineID = c.Param("machineID")
	siteID := c.Param("siteID")
	site, err := common.GetSiteFromIDString(ctx, nil, siteID, dbSession)
	if err != nil {
		logger.Warn().Err(err).Str("Site ID", siteID).Msg("error getting site from request")
		return machineID, nil, cutil.NewAPIError(http.StatusBadRequest, "Error retrieving Site in request", nil)
	}
	if site.InfrastructureProviderID != provider.ID {
		return machineID, nil, cutil.NewAPIError(http.StatusBadRequest, "Site specified in request doesn't belong to current org's Provider", nil)
	}

	return machineID, site, nil
}

func authorizeMachineValidationRetrieval(
	ctx context.Context,
	c echo.Context,
	logger zerolog.Logger,
	dbSession *cdb.Session,
	org string,
	dbUser *cdbm.User,
) (string, *cdbm.Site, bool, *cutil.APIError) {
	if dbUser == nil {
		return "", nil, false, cutil.NewAPIError(http.StatusInternalServerError, "Failed to retrieve current user", nil)
	}

	machineID := c.Param("id")
	if machineID == "" {
		apiErr := authorizeProviderAdminUser(logger, dbUser, org)
		if apiErr != nil {
			return "", nil, false, apiErr
		}
		provider, err := common.GetInfrastructureProviderForOrg(ctx, nil, dbSession, org)
		if err != nil {
			logger.Warn().Err(err).Msg("error getting infrastructure provider for org")
			return "", nil, false, cutil.NewAPIError(http.StatusBadRequest, "Failed to retrieve Infrastructure Provider for org", nil)
		}
		legacyMachineID, site, apiError := resolveMachineValidationTarget(ctx, c, logger, dbSession, provider)
		if apiError != nil {
			return legacyMachineID, nil, false, apiError
		}
		return legacyMachineID, site, true, nil
	}

	provider, tenant, apiErr := common.IsProviderOrTenant(ctx, logger, dbSession, org, dbUser, false, nil)
	if apiErr != nil {
		return machineID, nil, false, apiErr
	}

	machine, err := cdbm.NewMachineDAO(dbSession).GetByID(ctx, nil, machineID, []string{cdbm.SiteRelationName}, false)
	if err != nil {
		if errors.Is(err, cdb.ErrDoesNotExist) {
			return machineID, nil, false, cutil.NewAPIError(http.StatusNotFound, "Could not find Machine with specified ID", nil)
		}
		logger.Error().Err(err).Msg("failed to retrieve Machine details from DB")
		return machineID, nil, false, cutil.NewAPIError(http.StatusInternalServerError, "Failed to retrieve Machine details, DB error", nil)
	}
	if machine.Site == nil {
		logger.Error().Msg("Related Site was not returned for Machine DB entity")
		return machineID, nil, false, cutil.NewAPIError(http.StatusInternalServerError, "Failed to retrieve Site details for Machine, DB error", nil)
	}

	if provider != nil && machine.InfrastructureProviderID == provider.ID {
		return machineID, machine.Site, true, nil
	}

	if tenant != nil {
		enabledForSite, capErr := common.TenantHasTargetedInstanceCreation(ctx, nil, dbSession, tenant, &common.TenantPrivilegeScope{
			SiteID: &machine.SiteID,
		})
		if capErr != nil {
			logger.Error().Err(capErr).Msg("error checking effective targeted instance creation for Machine's Site")
			return machineID, nil, false, cutil.NewAPIError(http.StatusInternalServerError, "Error verifying capability for Machine's Site", nil)
		}
		if enabledForSite {
			return machineID, machine.Site, false, nil
		}
	}

	if provider != nil {
		logger.Error().Msg("Machine doesn't belong to org's Infrastructure provider")
		return machineID, nil, false, cutil.NewAPIError(http.StatusNotFound, "Could not find Machine with specified ID", nil)
	}

	return machineID, nil, false, cutil.NewAPIError(http.StatusForbidden, "Tenant does not have targeted Instance creation capability enabled", nil)
}

func authorizeMachineForValidationAdmin(
	ctx context.Context,
	logger zerolog.Logger,
	dbSession *cdb.Session,
	scp *sc.ClientPool,
	org string,
	dbUser *cdbm.User,
	machineID string,
) (tclient.Client, string, *cutil.APIError) {
	apiErr := authorizeProviderAdminUser(logger, dbUser, org)
	if apiErr != nil {
		return nil, "", apiErr
	}
	if machineID == "" {
		return nil, "", cutil.NewAPIError(http.StatusBadRequest, "Machine ID was not specified in URL", nil)
	}
	provider, err := common.GetInfrastructureProviderForOrg(ctx, nil, dbSession, org)
	if err != nil {
		logger.Warn().Err(err).Msg("error getting infrastructure provider for org")
		return nil, "", cutil.NewAPIError(http.StatusBadRequest, "Failed to retrieve Infrastructure Provider for org", nil)
	}
	machine, apiErr := getMachineForValidation(ctx, logger, dbSession, provider, machineID)
	if apiErr != nil {
		return nil, "", apiErr
	}
	stc, apiErr := common.GetRegisteredSiteClient(logger, scp, machine.Site)
	if apiErr != nil {
		return nil, "", apiErr
	}
	return stc, machine.Site.ID.String(), nil
}

func verifyMachineValidationRunOwnership(
	ctx context.Context,
	logger zerolog.Logger,
	stc tclient.Client,
	siteID string,
	machineID string,
	validationID string,
) *cutil.APIError {
	var runList corev1.MachineValidationRunList
	apiErr := common.ExecuteCoreGRPC(
		ctx,
		stc,
		corev1.Forge_GetMachineValidationRuns_FullMethodName,
		&corev1.MachineValidationRunListGetRequest{
			MachineId:      &corev1.MachineId{Id: machineID},
			IncludeHistory: true,
		},
		&runList,
		siteID,
	)
	if apiErr != nil {
		logAPIError(logger, apiErr, "Failed to retrieve Machine Validation runs via Core gRPC proxy")
		return apiErr
	}
	for _, run := range runList.GetRuns() {
		if strings.EqualFold(run.GetValidationId().GetValue(), validationID) {
			return nil
		}
	}
	return cutil.NewAPIError(http.StatusNotFound, "Could not find Machine Validation run with specified ID", nil)
}

func verifyMachineValidationRunItemOwnership(
	ctx context.Context,
	logger zerolog.Logger,
	stc tclient.Client,
	siteID string,
	validationID string,
	runItemID string,
) *cutil.APIError {
	var itemList corev1.MachineValidationRunItemList
	apiErr := common.ExecuteCoreGRPC(
		ctx,
		stc,
		corev1.Forge_FindMachineValidationRunItemsByIds_FullMethodName,
		&corev1.MachineValidationRunItemsByIdsRequest{
			RunItemIds: []*corev1.UUID{{Value: runItemID}},
		},
		&itemList,
		siteID,
	)
	if apiErr != nil {
		logAPIError(logger, apiErr, "Failed to retrieve Machine Validation run item via Core gRPC proxy")
		return apiErr
	}
	items := itemList.GetRunItems()
	if len(items) == 0 || !strings.EqualFold(items[0].GetValidationId().GetValue(), validationID) {
		return cutil.NewAPIError(http.StatusNotFound, "Could not find Machine Validation run item with specified ID", nil)
	}
	return nil
}

// GetAllMachineValidationRunItemsHandler lists planned run items for one Machine Validation run via Core.
type GetAllMachineValidationRunItemsHandler struct {
	dbSession *cdb.Session
	scp       *sc.ClientPool
}

// NewGetAllMachineValidationRunItemsHandler returns a new GetAllMachineValidationRunItemsHandler.
func NewGetAllMachineValidationRunItemsHandler(dbSession *cdb.Session, scp *sc.ClientPool) GetAllMachineValidationRunItemsHandler {
	return GetAllMachineValidationRunItemsHandler{
		dbSession: dbSession,
		scp:       scp,
	}
}

// Handle godoc
// @Summary Retrieve all run items for a Machine Validation run
// @Description Retrieve planned test execution items for a Machine Validation run, ordered by execution order index.
// @Tags Machine
// @Accept json
// @Produce json
// @Security ApiKeyAuth
// @Param org path string true "Name of NGC organization"
// @Param machineId path string true "ID of Machine"
// @Param validationId path string true "ID of Machine Validation run"
// @Param pageNumber query integer false "Page number of results returned"
// @Param pageSize query integer false "Number of results per page"
// @Param orderBy query string false "Run item ordering" Enums(ORDER_INDEX_ASC, ORDER_INDEX_DESC) default(ORDER_INDEX_ASC)
// @Success 200 {array} model.APIMachineValidationRunItem
// @Router /v2/org/{org}/nico/machine/{machineId}/validation/run/{validationId}/item [get]
func (gamvrih GetAllMachineValidationRunItemsHandler) Handle(c echo.Context) error {
	org, dbUser, ctx, logger, handlerSpan := common.SetupHandler("MachineValidationRunItem", "GetAll", c)
	if handlerSpan != nil {
		defer handlerSpan.End()
	}

	apiErr := authorizeProviderAdminUser(logger, dbUser, org)
	if apiErr != nil {
		return cutil.NewAPIErrorResponse(c, apiErr.Code, apiErr.Message, apiErr.Data)
	}

	machineID := c.Param("id")
	validationID := c.Param("validationId")
	cotel.SetAttribute(handlerSpan, attribute.String("machine_id", machineID))
	cotel.SetAttribute(handlerSpan, attribute.String("validation_id", validationID))
	_, err := uuid.Parse(validationID)
	if err != nil {
		return cutil.NewAPIErrorResponse(c, http.StatusBadRequest, "Invalid validation run ID specified in URL", nil)
	}

	err = common.ValidateKnownQueryParams(c.QueryParams(), pagination.PageRequest{})
	if err != nil {
		return cutil.NewAPIErrorResponse(c, http.StatusBadRequest, err.Error(), nil)
	}

	pageRequest := pagination.PageRequest{}
	err = c.Bind(&pageRequest)
	if err != nil {
		return cutil.NewAPIErrorResponse(c, http.StatusBadRequest, "Failed to parse request pagination data", nil)
	}
	if pageRequest.OrderByStr == nil {
		pageRequest.OrderByStr = cutil.GetPtr(machineValidationRunItemOrderByOrderIndexAsc)
	}
	err = pageRequest.Validate([]string{machineValidationRunItemOrderByFieldOrderIndex})
	if err != nil {
		return cutil.NewAPIErrorResponse(c, http.StatusBadRequest, "Failed to validate pagination request data", err)
	}

	stc, siteID, apiErr := authorizeMachineForValidationAdmin(ctx, logger, gamvrih.dbSession, gamvrih.scp, org, dbUser, machineID)
	if apiErr != nil {
		return cutil.NewAPIErrorResponse(c, apiErr.Code, apiErr.Message, apiErr.Data)
	}

	ctx, cancel := context.WithTimeout(ctx, cutil.WorkflowContextTimeout)
	defer cancel()

	apiErr = verifyMachineValidationRunOwnership(ctx, logger, stc, siteID, machineID, validationID)
	if apiErr != nil {
		return cutil.NewAPIErrorResponse(c, apiErr.Code, apiErr.Message, nil)
	}

	var idList corev1.MachineValidationRunItemIdList
	apiErr = common.ExecuteCoreGRPC(
		ctx,
		stc,
		corev1.Forge_FindMachineValidationRunItemIds_FullMethodName,
		&corev1.MachineValidationRunItemSearchFilter{
			ValidationId: &corev1.MachineValidationId{Value: validationID},
		},
		&idList,
		siteID,
	)
	if apiErr != nil {
		logAPIError(logger, apiErr, "Failed to retrieve Machine Validation run item IDs via Core gRPC proxy")
		return cutil.NewAPIErrorResponse(c, apiErr.Code, apiErr.Message, nil)
	}

	orderedIDs := slices.Clone(idList.GetRunItemIds())
	desc := pageRequest.OrderBy != nil && pageRequest.OrderBy.Order == cdbp.OrderDescending
	if desc {
		slices.Reverse(orderedIDs)
	}

	total := len(orderedIDs)
	start, end := sliceBounds(total, *pageRequest.Offset, *pageRequest.Limit)
	pageIDs := orderedIDs[start:end]

	pageItems := make([]model.APIMachineValidationRunItem, 0, len(pageIDs))
	if len(pageIDs) > 0 {
		var itemList corev1.MachineValidationRunItemList
		apiErr = common.ExecuteCoreGRPC(
			ctx,
			stc,
			corev1.Forge_FindMachineValidationRunItemsByIds_FullMethodName,
			&corev1.MachineValidationRunItemsByIdsRequest{RunItemIds: pageIDs},
			&itemList,
			siteID,
		)
		if apiErr != nil {
			logAPIError(logger, apiErr, "Failed to retrieve Machine Validation run items via Core gRPC proxy")
			return cutil.NewAPIErrorResponse(c, apiErr.Code, apiErr.Message, nil)
		}
		for _, protoItem := range itemList.GetRunItems() {
			apiItem := model.NewAPIMachineValidationRunItem(protoItem)
			if apiItem != nil {
				pageItems = append(pageItems, *apiItem)
			}
		}
		sort.Slice(pageItems, func(i, j int) bool {
			cmp := int(pageItems[i].OrderIndex) - int(pageItems[j].OrderIndex)
			if cmp == 0 {
				cmp = strings.Compare(pageItems[i].DisplayName, pageItems[j].DisplayName)
			}
			if cmp == 0 {
				cmp = strings.Compare(pageItems[i].RunItemID, pageItems[j].RunItemID)
			}
			if desc {
				return cmp > 0
			}
			return cmp < 0
		})
	}

	err = setPaginationHeader(c, logger, pageRequest, total)
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, pageItems)
}

// GetAllMachineValidationAttemptsHandler lists execution attempts for one Machine Validation run item via Core.
type GetAllMachineValidationAttemptsHandler struct {
	dbSession *cdb.Session
	scp       *sc.ClientPool
}

// NewGetAllMachineValidationAttemptsHandler returns a new GetAllMachineValidationAttemptsHandler.
func NewGetAllMachineValidationAttemptsHandler(dbSession *cdb.Session, scp *sc.ClientPool) GetAllMachineValidationAttemptsHandler {
	return GetAllMachineValidationAttemptsHandler{
		dbSession: dbSession,
		scp:       scp,
	}
}

// Handle godoc
// @Summary Retrieve all execution attempts for a Machine Validation run item
// @Description Retrieve execution attempts for a Machine Validation run item, ordered by attempt number.
// @Tags Machine
// @Accept json
// @Produce json
// @Security ApiKeyAuth
// @Param org path string true "Name of NGC organization"
// @Param machineId path string true "ID of Machine"
// @Param validationId path string true "ID of Machine Validation run"
// @Param runItemId path string true "ID of Machine Validation run item"
// @Param pageNumber query integer false "Page number of results returned"
// @Param pageSize query integer false "Number of results per page"
// @Param orderBy query string false "Attempt ordering" Enums(ATTEMPT_NUMBER_ASC, ATTEMPT_NUMBER_DESC) default(ATTEMPT_NUMBER_ASC)
// @Success 200 {array} model.APIMachineValidationAttempt
// @Router /v2/org/{org}/nico/machine/{machineId}/validation/run/{validationId}/item/{runItemId}/attempt [get]
func (gamvah GetAllMachineValidationAttemptsHandler) Handle(c echo.Context) error {
	org, dbUser, ctx, logger, handlerSpan := common.SetupHandler("MachineValidationAttempt", "GetAll", c)
	if handlerSpan != nil {
		defer handlerSpan.End()
	}

	apiErr := authorizeProviderAdminUser(logger, dbUser, org)
	if apiErr != nil {
		return cutil.NewAPIErrorResponse(c, apiErr.Code, apiErr.Message, apiErr.Data)
	}

	machineID := c.Param("id")
	validationID := c.Param("validationId")
	runItemID := c.Param("runItemId")
	cotel.SetAttribute(handlerSpan, attribute.String("machine_id", machineID))
	cotel.SetAttribute(handlerSpan, attribute.String("validation_id", validationID))
	cotel.SetAttribute(handlerSpan, attribute.String("run_item_id", runItemID))
	_, err := uuid.Parse(validationID)
	if err != nil {
		return cutil.NewAPIErrorResponse(c, http.StatusBadRequest, "Invalid validation run ID specified in URL", nil)
	}
	_, err = uuid.Parse(runItemID)
	if err != nil {
		return cutil.NewAPIErrorResponse(c, http.StatusBadRequest, "Invalid run item ID specified in URL", nil)
	}

	err = common.ValidateKnownQueryParams(c.QueryParams(), pagination.PageRequest{})
	if err != nil {
		return cutil.NewAPIErrorResponse(c, http.StatusBadRequest, err.Error(), nil)
	}

	pageRequest := pagination.PageRequest{}
	err = c.Bind(&pageRequest)
	if err != nil {
		return cutil.NewAPIErrorResponse(c, http.StatusBadRequest, "Failed to parse request pagination data", nil)
	}
	if pageRequest.OrderByStr == nil {
		pageRequest.OrderByStr = cutil.GetPtr(machineValidationAttemptOrderByAttemptNumberAsc)
	}
	err = pageRequest.Validate([]string{machineValidationAttemptOrderByFieldAttemptNumber})
	if err != nil {
		return cutil.NewAPIErrorResponse(c, http.StatusBadRequest, "Failed to validate pagination request data", err)
	}

	stc, siteID, apiErr := authorizeMachineForValidationAdmin(ctx, logger, gamvah.dbSession, gamvah.scp, org, dbUser, machineID)
	if apiErr != nil {
		return cutil.NewAPIErrorResponse(c, apiErr.Code, apiErr.Message, apiErr.Data)
	}

	ctx, cancel := context.WithTimeout(ctx, cutil.WorkflowContextTimeout)
	defer cancel()

	apiErr = verifyMachineValidationRunOwnership(ctx, logger, stc, siteID, machineID, validationID)
	if apiErr != nil {
		return cutil.NewAPIErrorResponse(c, apiErr.Code, apiErr.Message, nil)
	}
	apiErr = verifyMachineValidationRunItemOwnership(ctx, logger, stc, siteID, validationID, runItemID)
	if apiErr != nil {
		return cutil.NewAPIErrorResponse(c, apiErr.Code, apiErr.Message, nil)
	}

	var attemptList corev1.MachineValidationAttemptList
	apiErr = common.ExecuteCoreGRPC(
		ctx,
		stc,
		corev1.Forge_FindMachineValidationAttempts_FullMethodName,
		&corev1.MachineValidationAttemptSearchFilter{
			RunItemId: &corev1.UUID{Value: runItemID},
		},
		&attemptList,
		siteID,
	)
	if apiErr != nil {
		logAPIError(logger, apiErr, "Failed to retrieve Machine Validation attempts via Core gRPC proxy")
		return cutil.NewAPIErrorResponse(c, apiErr.Code, apiErr.Message, nil)
	}

	protoAttempts := attemptList.GetAttempts()
	allItems := make([]model.APIMachineValidationAttempt, 0, len(protoAttempts))
	for _, protoAttempt := range protoAttempts {
		apiAttempt := model.NewAPIMachineValidationAttempt(protoAttempt)
		if apiAttempt != nil {
			allItems = append(allItems, *apiAttempt)
		}
	}

	desc := pageRequest.OrderBy != nil && pageRequest.OrderBy.Order == cdbp.OrderDescending
	sort.Slice(allItems, func(i, j int) bool {
		cmp := int(allItems[i].AttemptNumber) - int(allItems[j].AttemptNumber)
		if cmp == 0 {
			cmp = strings.Compare(allItems[i].AttemptID, allItems[j].AttemptID)
		}
		if desc {
			return cmp > 0
		}
		return cmp < 0
	})

	total := len(allItems)
	start, end := sliceBounds(total, *pageRequest.Offset, *pageRequest.Limit)
	pageItems := allItems[start:end]

	err = setPaginationHeader(c, logger, pageRequest, total)
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, pageItems)
}

// GetMachineValidationAttemptHandler retrieves one execution attempt for a Machine Validation run item via Core.
type GetMachineValidationAttemptHandler struct {
	dbSession *cdb.Session
	scp       *sc.ClientPool
}

// NewGetMachineValidationAttemptHandler returns a new GetMachineValidationAttemptHandler.
func NewGetMachineValidationAttemptHandler(dbSession *cdb.Session, scp *sc.ClientPool) GetMachineValidationAttemptHandler {
	return GetMachineValidationAttemptHandler{
		dbSession: dbSession,
		scp:       scp,
	}
}

// Handle godoc
// @Summary Retrieve a Machine Validation execution attempt
// @Description Retrieve one execution attempt for a Machine Validation run item.
// @Tags Machine
// @Accept json
// @Produce json
// @Security ApiKeyAuth
// @Param org path string true "Name of NGC organization"
// @Param machineId path string true "ID of Machine"
// @Param validationId path string true "ID of Machine Validation run"
// @Param runItemId path string true "ID of Machine Validation run item"
// @Param attemptId path string true "ID of Machine Validation attempt"
// @Success 200 {object} model.APIMachineValidationAttempt
// @Router /v2/org/{org}/nico/machine/{machineId}/validation/run/{validationId}/item/{runItemId}/attempt/{attemptId} [get]
func (gmvah GetMachineValidationAttemptHandler) Handle(c echo.Context) error {
	org, dbUser, ctx, logger, handlerSpan := common.SetupHandler("MachineValidationAttempt", "Get", c)
	if handlerSpan != nil {
		defer handlerSpan.End()
	}

	apiErr := authorizeProviderAdminUser(logger, dbUser, org)
	if apiErr != nil {
		return cutil.NewAPIErrorResponse(c, apiErr.Code, apiErr.Message, apiErr.Data)
	}

	machineID := c.Param("id")
	validationID := c.Param("validationId")
	runItemID := c.Param("runItemId")
	attemptID := c.Param("attemptId")
	cotel.SetAttribute(handlerSpan, attribute.String("machine_id", machineID))
	cotel.SetAttribute(handlerSpan, attribute.String("validation_id", validationID))
	cotel.SetAttribute(handlerSpan, attribute.String("run_item_id", runItemID))
	cotel.SetAttribute(handlerSpan, attribute.String("attempt_id", attemptID))
	_, err := uuid.Parse(validationID)
	if err != nil {
		return cutil.NewAPIErrorResponse(c, http.StatusBadRequest, "Invalid validation run ID specified in URL", nil)
	}
	_, err = uuid.Parse(runItemID)
	if err != nil {
		return cutil.NewAPIErrorResponse(c, http.StatusBadRequest, "Invalid run item ID specified in URL", nil)
	}
	_, err = uuid.Parse(attemptID)
	if err != nil {
		return cutil.NewAPIErrorResponse(c, http.StatusBadRequest, "Invalid attempt ID specified in URL", nil)
	}

	err = common.ValidateKnownQueryParams(c.QueryParams())
	if err != nil {
		return cutil.NewAPIErrorResponse(c, http.StatusBadRequest, err.Error(), nil)
	}

	stc, siteID, apiErr := authorizeMachineForValidationAdmin(ctx, logger, gmvah.dbSession, gmvah.scp, org, dbUser, machineID)
	if apiErr != nil {
		return cutil.NewAPIErrorResponse(c, apiErr.Code, apiErr.Message, apiErr.Data)
	}

	ctx, cancel := context.WithTimeout(ctx, cutil.WorkflowContextTimeout)
	defer cancel()

	apiErr = verifyMachineValidationRunOwnership(ctx, logger, stc, siteID, machineID, validationID)
	if apiErr != nil {
		return cutil.NewAPIErrorResponse(c, apiErr.Code, apiErr.Message, nil)
	}
	apiErr = verifyMachineValidationRunItemOwnership(ctx, logger, stc, siteID, validationID, runItemID)
	if apiErr != nil {
		return cutil.NewAPIErrorResponse(c, apiErr.Code, apiErr.Message, nil)
	}

	var protoAttempt corev1.MachineValidationAttempt
	apiErr = common.ExecuteCoreGRPC(
		ctx,
		stc,
		corev1.Forge_GetMachineValidationAttempt_FullMethodName,
		&corev1.MachineValidationAttemptGetRequest{
			AttemptId: &corev1.UUID{Value: attemptID},
		},
		&protoAttempt,
		siteID,
	)
	if apiErr != nil {
		logAPIError(logger, apiErr, "Failed to retrieve Machine Validation attempt via Core gRPC proxy")
		return cutil.NewAPIErrorResponse(c, apiErr.Code, apiErr.Message, nil)
	}
	if !strings.EqualFold(protoAttempt.GetRunItemId().GetValue(), runItemID) {
		return cutil.NewAPIErrorResponse(c, http.StatusNotFound, "Could not find Machine Validation attempt with specified ID", nil)
	}

	return c.JSON(http.StatusOK, model.NewAPIMachineValidationAttempt(&protoAttempt))
}

// GetMachineValidationResultsHandler retrieves validation results for one Machine via Core.
type GetMachineValidationResultsHandler struct {
	dbSession *cdb.Session
	scp       *sc.ClientPool
}

// NewGetMachineValidationResultsHandler initializes and returns a new handler to get MachineValidationResults.
func NewGetMachineValidationResultsHandler(dbSession *cdb.Session, scp *sc.ClientPool) GetMachineValidationResultsHandler {
	return GetMachineValidationResultsHandler{
		dbSession: dbSession,
		scp:       scp,
	}
}

// Handle godoc
// @Summary Get Machine validation results
// @Description Get Machine validation results. Privileged Tenants receive empty stdOut and stdErr fields.
// @Tags machine
// @Accept json
// @Produce json
// @Security ApiKeyAuth
// @Param org path string true "Name of NGC organization"
// @Param machineId path string true "ID of Machine"
// @Success 200 {object} []model.APIMachineValidationResult
// @Router /v2/org/{org}/nico/machine/{machineId}/validation/result [get]
func (handler GetMachineValidationResultsHandler) Handle(c echo.Context) error {
	org, dbUser, ctx, logger, handlerSpan := common.SetupHandler("MachineValidationResult", "Get", c)
	if handlerSpan != nil {
		defer handlerSpan.End()
	}

	machineID, site, isProvider, apiError := authorizeMachineValidationRetrieval(ctx, c, logger, handler.dbSession, org, dbUser)
	cotel.SetAttribute(handlerSpan, attribute.String("machine_id", machineID))
	if apiError != nil {
		return cutil.NewAPIErrorResponse(c, apiError.Code, apiError.Message, apiError.Data)
	}

	stc, apiError := common.GetRegisteredSiteClient(logger, handler.scp, site)
	if apiError != nil {
		return cutil.NewAPIErrorResponse(c, apiError.Code, apiError.Message, apiError.Data)
	}

	ctx, cancel := context.WithTimeout(ctx, cutil.WorkflowContextTimeout)
	defer cancel()

	var getProtoResponse corev1.MachineValidationResultList
	apiError = common.ExecuteCoreGRPC(
		ctx,
		stc,
		corev1.Forge_GetMachineValidationResults_FullMethodName,
		&corev1.MachineValidationGetRequest{
			MachineId:      &corev1.MachineId{Id: machineID},
			IncludeHistory: true,
		},
		&getProtoResponse,
		site.ID.String(),
	)
	if apiError != nil {
		logAPIError(logger, apiError, "Failed to retrieve Machine Validation results via Core gRPC proxy")
		return cutil.NewAPIErrorResponse(c, apiError.Code, apiError.Message, nil)
	}

	response := make([]*model.APIMachineValidationResult, 0, len(getProtoResponse.GetResults()))
	for _, proto := range getProtoResponse.GetResults() {
		response = append(response, model.NewAPIMachineValidationResult(proto, isProvider))
	}
	return c.JSON(http.StatusOK, response)
}

// GetAllMachineValidationRunsHandler lists Machine Validation runs across a Site via Core.
type GetAllMachineValidationRunsHandler struct {
	dbSession *cdb.Session
	scp       *sc.ClientPool
}

// NewGetAllMachineValidationRunsHandler returns a new GetAllMachineValidationRunsHandler.
func NewGetAllMachineValidationRunsHandler(dbSession *cdb.Session, scp *sc.ClientPool) GetAllMachineValidationRunsHandler {
	return GetAllMachineValidationRunsHandler{
		dbSession: dbSession,
		scp:       scp,
	}
}

// Handle godoc
// @Summary Retrieve all Machine Validation runs for a Site
// @Description Retrieve Machine Validation runs across all Machines on a Site.
// @Tags Machine
// @Accept json
// @Produce json
// @Security ApiKeyAuth
// @Param org path string true "Name of NGC organization"
// @Param siteId query string true "ID of Site"
// @Param machineId query []string false "Filter by Machine ID"
// @Param state query []string false "Filter by validation run state"
// @Param context query []string false "Filter by validation context"
// @Param pageNumber query integer false "Page number of results returned"
// @Param pageSize query integer false "Number of results per page"
// @Param orderBy query string false "Run ordering" Enums(START_TIME_ASC, START_TIME_DESC) default(START_TIME_DESC)
// @Success 200 {array} model.APIMachineValidationRun
// @Router /v2/org/{org}/nico/machine/validation/run [get]
func (gamvrh GetAllMachineValidationRunsHandler) Handle(c echo.Context) error {
	org, dbUser, ctx, logger, handlerSpan := common.SetupHandler("MachineValidationRun", "GetAll", c)
	if handlerSpan != nil {
		defer handlerSpan.End()
	}

	provider, tenant, apiErr := common.IsProviderOrTenant(ctx, logger, gamvrh.dbSession, org, dbUser, false, nil)
	if apiErr != nil {
		return cutil.NewAPIErrorResponse(c, apiErr.Code, apiErr.Message, apiErr.Data)
	}

	apiRequest := model.APIMachineValidationRunsGetAllRequest{}
	err := common.ValidateKnownQueryParams(c.QueryParams(), apiRequest, pagination.PageRequest{})
	if err != nil {
		return cutil.NewAPIErrorResponse(c, http.StatusBadRequest, err.Error(), nil)
	}
	err = c.Bind(&apiRequest)
	if err != nil {
		return cutil.NewAPIErrorResponse(c, http.StatusBadRequest, "Failed to parse request data, potentially invalid structure", nil)
	}
	err = apiRequest.Validate()
	if err != nil {
		return cutil.NewAPIErrorResponse(c, http.StatusBadRequest, "Error validating Machine Validation run retrieval request data", err)
	}

	pageRequest := pagination.PageRequest{}
	err = c.Bind(&pageRequest)
	if err != nil {
		return cutil.NewAPIErrorResponse(c, http.StatusBadRequest, "Failed to parse request pagination data", nil)
	}
	if pageRequest.OrderByStr == nil {
		pageRequest.OrderByStr = cutil.GetPtr(machineValidationRunOrderByStartTimeDesc)
	}
	err = pageRequest.Validate([]string{machineValidationRunOrderByFieldStartTime})
	if err != nil {
		return cutil.NewAPIErrorResponse(c, http.StatusBadRequest, "Failed to validate pagination request data", err)
	}

	var privilegedSiteIDs []uuid.UUID
	if tenant != nil {
		privilegedSiteIDs, err = common.GetPrivilegedAccessSiteIDsForTenant(ctx, nil, gamvrh.dbSession, tenant)
		if err != nil {
			logger.Error().Err(err).Msg("error resolving privileged Site access for Tenant")
			return cutil.NewAPIErrorResponse(c, http.StatusInternalServerError, "Failed to verify privileges for Tenant", nil)
		}
		if len(privilegedSiteIDs) == 0 && provider == nil {
			return cutil.NewAPIErrorResponse(c, http.StatusForbidden, "Tenant does not have targeted Instance creation capability enabled", nil)
		}
	}

	site, err := common.GetSiteFromIDString(ctx, nil, apiRequest.SiteID, gamvrh.dbSession)
	if err != nil {
		if errors.Is(err, cdb.ErrDoesNotExist) || errors.Is(err, common.ErrInvalidID) {
			return cutil.NewAPIErrorResponse(c, http.StatusBadRequest, fmt.Sprintf("Could not find Site with ID specified in request data: %s", apiRequest.SiteID), nil)
		}
		logger.Error().Err(err).Str("Site ID", apiRequest.SiteID).Msg("error retrieving Site from DB")
		return cutil.NewAPIErrorResponse(c, http.StatusInternalServerError, "Failed to retrieve Site due to DB error", nil)
	}

	hasProviderAccess := provider != nil && site.InfrastructureProviderID == provider.ID
	hasTenantAccess := tenant != nil && slices.Contains(privilegedSiteIDs, site.ID)
	if !hasProviderAccess && !hasTenantAccess {
		if provider != nil {
			return cutil.NewAPIErrorResponse(c, http.StatusForbidden, "Site specified in request doesn't belong to current org's Provider", nil)
		}
		return cutil.NewAPIErrorResponse(c, http.StatusForbidden, "Tenant does not have targeted Instance creation capability enabled", nil)
	}

	stc, apiErr := common.GetRegisteredSiteClient(logger, gamvrh.scp, site)
	if apiErr != nil {
		return cutil.NewAPIErrorResponse(c, apiErr.Code, apiErr.Message, apiErr.Data)
	}

	ctx, cancel := context.WithTimeout(ctx, cutil.WorkflowContextTimeout)
	defer cancel()

	var coreResp corev1.MachineValidationRunList
	apiErr = common.ExecuteCoreGRPC(
		ctx,
		stc,
		corev1.Forge_GetMachineValidationRuns_FullMethodName,
		apiRequest.ToProto(),
		&coreResp,
		site.ID.String(),
	)
	if apiErr != nil {
		logAPIError(logger, apiErr, "Failed to retrieve Machine Validation runs via Core gRPC proxy")
		return cutil.NewAPIErrorResponse(c, apiErr.Code, apiErr.Message, nil)
	}

	protoRuns := coreResp.GetRuns()
	filteredRuns := make([]model.APIMachineValidationRun, 0, len(protoRuns))
	for _, protoRun := range protoRuns {
		apiRun := model.NewAPIMachineValidationRun(protoRun)
		if apiRun == nil {
			continue
		}
		if len(apiRequest.MachineIDs) > 0 && !slices.Contains(apiRequest.MachineIDs, apiRun.MachineID) {
			continue
		}
		if len(apiRequest.States) > 0 && !slices.Contains(apiRequest.States, string(apiRun.Status.State)) {
			continue
		}
		if len(apiRequest.Contexts) > 0 && !slices.Contains(apiRequest.Contexts, apiRun.Context) {
			continue
		}
		filteredRuns = append(filteredRuns, *apiRun)
	}
	sortMachineValidationRuns(filteredRuns, pageRequest.OrderBy)

	total := len(filteredRuns)
	start, end := sliceBounds(total, *pageRequest.Offset, *pageRequest.Limit)
	pageItems := filteredRuns[start:end]

	err = setPaginationHeader(c, logger, pageRequest, total)
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, pageItems)
}

// GetAllMachineValidationRunHandler retrieves validation runs for one Machine via Core.
type GetAllMachineValidationRunHandler struct {
	dbSession *cdb.Session
	scp       *sc.ClientPool
}

// NewGetAllMachineValidationRunHandler initializes and returns a new handler to get all MachineValidationRuns.
func NewGetAllMachineValidationRunHandler(dbSession *cdb.Session, scp *sc.ClientPool) GetAllMachineValidationRunHandler {
	return GetAllMachineValidationRunHandler{
		dbSession: dbSession,
		scp:       scp,
	}
}

// Handle godoc
// @Summary Get Machine validation runs
// @Description Get Machine validation runs
// @Tags machine
// @Accept json
// @Produce json
// @Security ApiKeyAuth
// @Param org path string true "Name of NGC organization"
// @Param machineId path string true "ID of Machine"
// @Success 200 {object} []model.APIMachineValidationRun
// @Router /v2/org/{org}/nico/machine/{machineId}/validation/run [get]
func (handler GetAllMachineValidationRunHandler) Handle(c echo.Context) error {
	org, dbUser, ctx, logger, handlerSpan := common.SetupHandler("MachineValidationRun", "GetAll", c)
	if handlerSpan != nil {
		defer handlerSpan.End()
	}

	machineID, site, _, apiError := authorizeMachineValidationRetrieval(ctx, c, logger, handler.dbSession, org, dbUser)
	cotel.SetAttribute(handlerSpan, attribute.String("machine_id", machineID))
	if apiError != nil {
		return cutil.NewAPIErrorResponse(c, apiError.Code, apiError.Message, apiError.Data)
	}

	stc, apiError := common.GetRegisteredSiteClient(logger, handler.scp, site)
	if apiError != nil {
		return cutil.NewAPIErrorResponse(c, apiError.Code, apiError.Message, apiError.Data)
	}

	ctx, cancel := context.WithTimeout(ctx, cutil.WorkflowContextTimeout)
	defer cancel()

	var getProtoResponse corev1.MachineValidationRunList
	apiError = common.ExecuteCoreGRPC(
		ctx,
		stc,
		corev1.Forge_GetMachineValidationRuns_FullMethodName,
		&corev1.MachineValidationRunListGetRequest{
			MachineId:      &corev1.MachineId{Id: machineID},
			IncludeHistory: true,
		},
		&getProtoResponse,
		site.ID.String(),
	)
	if apiError != nil {
		logAPIError(logger, apiError, "Failed to retrieve Machine Validation runs via Core gRPC proxy")
		return cutil.NewAPIErrorResponse(c, apiError.Code, apiError.Message, nil)
	}

	response := make([]*model.APIMachineValidationRun, 0, len(getProtoResponse.GetRuns()))
	for _, proto := range getProtoResponse.GetRuns() {
		response = append(response, model.NewAPIMachineValidationRun(proto))
	}
	return c.JSON(http.StatusOK, response)
}

// GetAllMachineValidationExternalConfigHandler retrieves all legacy MachineValidationExternalConfigs on a Site via Core.
type GetAllMachineValidationExternalConfigHandler struct {
	dbSession *cdb.Session
	scp       *sc.ClientPool
}

// NewGetAllMachineValidationExternalConfigHandler initializes and returns a new handler to get all MachineValidationExternalConfigs.
func NewGetAllMachineValidationExternalConfigHandler(dbSession *cdb.Session, scp *sc.ClientPool) GetAllMachineValidationExternalConfigHandler {
	return GetAllMachineValidationExternalConfigHandler{
		dbSession: dbSession,
		scp:       scp,
	}
}

// Handle godoc
// @Summary Get all MachineValidationExternalConfigs
// @Description Get all MachineValidationExternalConfigs
// @Tags MachineValidationTest
// @Accept json
// @Produce json
// @Security ApiKeyAuth
// @Param org path string true "Name of NGC organization"
// @Success 200 {object} []model.APIMachineValidationExternalConfig
// @Router /v2/org/{org}/nico/site/{site}/machine-validation/external-config [get]
func (handler GetAllMachineValidationExternalConfigHandler) Handle(c echo.Context) error {
	org, dbUser, ctx, logger, handlerSpan := common.SetupHandler("MachineValidationExternalConfig", "GetAll", c)
	if handlerSpan != nil {
		defer handlerSpan.End()
	}

	apiErr := authorizeProviderAdminUser(logger, dbUser, org)
	if apiErr != nil {
		return cutil.NewAPIErrorResponse(c, apiErr.Code, apiErr.Message, apiErr.Data)
	}
	siteID := c.Param("siteID")

	ip, err := common.GetInfrastructureProviderForOrg(ctx, nil, handler.dbSession, org)
	if err != nil {
		logger.Warn().Err(err).Msg("error getting infrastructure provider for org")
		return cutil.NewAPIErrorResponse(c, http.StatusBadRequest, "Failed to retrieve Infrastructure Provider for org", nil)
	}

	site, err := common.GetSiteFromIDString(ctx, nil, siteID, handler.dbSession)
	if err != nil {
		logger.Warn().Err(err).Str("Site ID", siteID).Msg("error getting site from request")
		return cutil.NewAPIErrorResponse(c, http.StatusBadRequest, "Error retrieving Site in request", nil)
	}
	if site.InfrastructureProviderID != ip.ID {
		return cutil.NewAPIErrorResponse(c, http.StatusBadRequest, "Site specified in request doesn't belong to current org's Provider", nil)
	}

	stc, apiErr := common.GetRegisteredSiteClient(logger, handler.scp, site)
	if apiErr != nil {
		return cutil.NewAPIErrorResponse(c, apiErr.Code, apiErr.Message, apiErr.Data)
	}

	ctx, cancel := context.WithTimeout(ctx, cutil.WorkflowContextTimeout)
	defer cancel()

	var getProtoResponse corev1.GetMachineValidationExternalConfigsResponse
	apiErr = common.ExecuteCoreGRPC(
		ctx,
		stc,
		corev1.Forge_GetMachineValidationExternalConfigs_FullMethodName,
		&corev1.GetMachineValidationExternalConfigsRequest{},
		&getProtoResponse,
		site.ID.String(),
	)
	if apiErr != nil {
		logAPIError(logger, apiErr, "Failed to retrieve Machine Validation external configs via Core gRPC proxy")
		return cutil.NewAPIErrorResponse(c, apiErr.Code, apiErr.Message, nil)
	}

	response := make([]*model.APIMachineValidationExternalConfig, 0, len(getProtoResponse.GetConfigs()))
	for _, proto := range getProtoResponse.GetConfigs() {
		response = append(response, model.NewAPIMachineValidationExternalConfig(proto))
	}
	return c.JSON(http.StatusOK, response)
}

// GetMachineValidationExternalConfigHandler retrieves one legacy MachineValidationExternalConfig on a Site via Core.
type GetMachineValidationExternalConfigHandler struct {
	dbSession *cdb.Session
	scp       *sc.ClientPool
}

// NewGetMachineValidationExternalConfigHandler initializes and returns a new handler to get MachineValidationExternalConfig.
func NewGetMachineValidationExternalConfigHandler(dbSession *cdb.Session, scp *sc.ClientPool) GetMachineValidationExternalConfigHandler {
	return GetMachineValidationExternalConfigHandler{
		dbSession: dbSession,
		scp:       scp,
	}
}

// Handle godoc
// @Summary Get MachineValidationExternalConfig
// @Description Get MachineValidationExternalConfig
// @Tags MachineValidationTest
// @Accept json
// @Produce json
// @Security ApiKeyAuth
// @Param org path string true "Name of NGC organization"
// @Success 200 {object} model.APIMachineValidationExternalConfig
// @Router /v2/org/{org}/nico/site/{site}/machine-validation/external-config/{name} [get]
func (handler GetMachineValidationExternalConfigHandler) Handle(c echo.Context) error {
	org, dbUser, ctx, logger, handlerSpan := common.SetupHandler("MachineValidationExternalConfig", "Get", c)
	if handlerSpan != nil {
		defer handlerSpan.End()
	}

	apiErr := authorizeProviderAdminUser(logger, dbUser, org)
	if apiErr != nil {
		return cutil.NewAPIErrorResponse(c, apiErr.Code, apiErr.Message, apiErr.Data)
	}
	siteID := c.Param("siteID")

	cfgName := c.Param("cfgName")
	cotel.SetAttribute(handlerSpan, attribute.String("external_config_name", cfgName))

	ip, err := common.GetInfrastructureProviderForOrg(ctx, nil, handler.dbSession, org)
	if err != nil {
		logger.Warn().Err(err).Msg("error getting infrastructure provider for org")
		return cutil.NewAPIErrorResponse(c, http.StatusBadRequest, "Failed to retrieve Infrastructure Provider for org", nil)
	}

	site, err := common.GetSiteFromIDString(ctx, nil, siteID, handler.dbSession)
	if err != nil {
		logger.Warn().Err(err).Str("Site ID", siteID).Msg("error getting site from request")
		return cutil.NewAPIErrorResponse(c, http.StatusBadRequest, "Error retrieving Site in request", nil)
	}
	if site.InfrastructureProviderID != ip.ID {
		return cutil.NewAPIErrorResponse(c, http.StatusBadRequest, "Site specified in request doesn't belong to current org's Provider", nil)
	}

	stc, apiErr := common.GetRegisteredSiteClient(logger, handler.scp, site)
	if apiErr != nil {
		return cutil.NewAPIErrorResponse(c, apiErr.Code, apiErr.Message, apiErr.Data)
	}

	ctx, cancel := context.WithTimeout(ctx, cutil.WorkflowContextTimeout)
	defer cancel()

	var getProtoResponse corev1.GetMachineValidationExternalConfigsResponse
	apiErr = common.ExecuteCoreGRPC(
		ctx,
		stc,
		corev1.Forge_GetMachineValidationExternalConfigs_FullMethodName,
		&corev1.GetMachineValidationExternalConfigsRequest{
			Names: []string{cfgName},
		},
		&getProtoResponse,
		site.ID.String(),
	)
	if apiErr != nil {
		logAPIError(logger, apiErr, "Failed to retrieve Machine Validation external config via Core gRPC proxy")
		return cutil.NewAPIErrorResponse(c, apiErr.Code, apiErr.Message, nil)
	}

	configs := getProtoResponse.GetConfigs()
	if len(configs) == 0 {
		return cutil.NewAPIErrorResponse(c, http.StatusNotFound, "No Machine Validation External Config found", nil)
	}
	if len(configs) > 1 {
		logger.Error().Int("count", len(configs)).Str("external_config_name", cfgName).Msg("unexpected multiple MachineValidationExternalConfig entries returned")
		return cutil.NewAPIErrorResponse(c, http.StatusInternalServerError, "More than one Machine Validation External Config found", nil)
	}

	return c.JSON(http.StatusOK, model.NewAPIMachineValidationExternalConfig(configs[0]))
}

// DeleteMachineValidationExternalConfigHandler deletes an existing legacy MachineValidationExternalConfig via Core.
type DeleteMachineValidationExternalConfigHandler struct {
	dbSession *cdb.Session
	scp       *sc.ClientPool
}

// NewDeleteMachineValidationExternalConfigHandler initializes and returns a new handler for deleting MachineValidationExternalConfig.
func NewDeleteMachineValidationExternalConfigHandler(dbSession *cdb.Session, scp *sc.ClientPool) DeleteMachineValidationExternalConfigHandler {
	return DeleteMachineValidationExternalConfigHandler{
		dbSession: dbSession,
		scp:       scp,
	}
}

// Handle godoc
// @Summary Delete a MachineValidationExternalConfig
// @Description Delete a MachineValidationExternalConfig
// @Tags MachineValidationTest
// @Accept json
// @Produce json
// @Security ApiKeyAuth
// @Param org path string true "Name of NGC organization"
// @Success 202
// @Router /v2/org/{org}/nico/site/{site}/machine-validation/external-config/{name} [delete]
func (handler DeleteMachineValidationExternalConfigHandler) Handle(c echo.Context) error {
	org, dbUser, ctx, logger, handlerSpan := common.SetupHandler("MachineValidationExternalConfig", "Delete", c)
	if handlerSpan != nil {
		defer handlerSpan.End()
	}

	apiErr := authorizeProviderAdminUser(logger, dbUser, org)
	if apiErr != nil {
		return cutil.NewAPIErrorResponse(c, apiErr.Code, apiErr.Message, apiErr.Data)
	}
	siteID := c.Param("siteID")

	extCfgName := c.Param("cfgName")
	cotel.SetAttribute(handlerSpan, attribute.String("external_config_name", extCfgName))

	ip, err := common.GetInfrastructureProviderForOrg(ctx, nil, handler.dbSession, org)
	if err != nil {
		logger.Warn().Err(err).Msg("error getting infrastructure provider for org")
		return cutil.NewAPIErrorResponse(c, http.StatusBadRequest, "Failed to retrieve Infrastructure Provider for org", nil)
	}

	site, err := common.GetSiteFromIDString(ctx, nil, siteID, handler.dbSession)
	if err != nil {
		logger.Warn().Err(err).Str("Site ID", siteID).Msg("error getting site from request")
		return cutil.NewAPIErrorResponse(c, http.StatusBadRequest, "Error retrieving Site in request", nil)
	}
	if site.InfrastructureProviderID != ip.ID {
		return cutil.NewAPIErrorResponse(c, http.StatusBadRequest, "Site specified in request doesn't belong to current org's Provider", nil)
	}

	stc, apiErr := common.GetRegisteredSiteClient(logger, handler.scp, site)
	if apiErr != nil {
		return cutil.NewAPIErrorResponse(c, apiErr.Code, apiErr.Message, apiErr.Data)
	}

	ctx, cancel := context.WithTimeout(ctx, cutil.WorkflowContextTimeout)
	defer cancel()

	apiErr = common.ExecuteCoreGRPC(
		ctx,
		stc,
		corev1.Forge_RemoveMachineValidationExternalConfig_FullMethodName,
		&corev1.RemoveMachineValidationExternalConfigRequest{
			Name: extCfgName,
		},
		nil,
		site.ID.String(),
	)
	if apiErr != nil {
		logAPIError(logger, apiErr, "Failed to delete Machine Validation external config via Core gRPC proxy")
		if apiErr.Code == http.StatusNotFound {
			return cutil.NewAPIErrorResponse(c, http.StatusNotFound, "No Machine Validation External Config found", nil)
		}
		return cutil.NewAPIErrorResponse(c, apiErr.Code, apiErr.Message, nil)
	}

	return c.JSON(http.StatusAccepted, model.NewAPIDeletionAcceptedResponse())
}
