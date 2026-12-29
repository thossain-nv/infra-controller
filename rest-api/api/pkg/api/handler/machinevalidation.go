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
	tp "go.temporal.io/sdk/temporal"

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
	"github.com/NVIDIA/infra-controller/rest-api/workflow/pkg/queue"
)

const (
	machineValidationTestOrderByFieldVersion = "version"
	machineValidationTestOrderByFieldName    = "name"
	machineValidationTestOrderByVersionDesc  = "VERSION_DESC"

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

// LegacyCreateMachineValidationTestHandler serves the deprecated Site-scoped test creation route.
type LegacyCreateMachineValidationTestHandler struct {
	dbSession *cdb.Session
	tc        tclient.Client
	scp       *sc.ClientPool
	cfg       *config.Config
}

// NewLegacyCreateMachineValidationTestHandler returns a new LegacyCreateMachineValidationTestHandler.
func NewLegacyCreateMachineValidationTestHandler(dbSession *cdb.Session, tc tclient.Client, scp *sc.ClientPool, cfg *config.Config) LegacyCreateMachineValidationTestHandler {
	return LegacyCreateMachineValidationTestHandler{
		dbSession: dbSession,
		tc:        tc,
		scp:       scp,
		cfg:       cfg,
	}
}

func (handler LegacyCreateMachineValidationTestHandler) Handle(c echo.Context) error {
	org, dbUser, ctx, logger, handlerSpan := common.SetupHandler("MachineValidationTest", "Create", c)
	if handlerSpan != nil {
		defer handlerSpan.End()
	}
	if dbUser == nil {
		return cutil.NewAPIErrorResponse(c, http.StatusInternalServerError, "Failed to retrieve current user", nil)
	}
	siteID := c.Param("siteID")

	// Validate org
	ok, err := auth.ValidateOrgMembership(dbUser, org)
	if !ok {
		if err != nil {
			logger.Error().Err(err).Msg("error validating org membership for User in request")
		} else {
			logger.Warn().Msg("could not validate org membership for user, access denied")
		}
		return cutil.NewAPIErrorResponse(c, http.StatusForbidden, fmt.Sprintf("Failed to validate membership for org: %s", org), nil)
	}

	// Validate role, only Provider Admins are allowed to create MachineValidationTest
	ok = auth.ValidateUserRoles(dbUser, org, nil, auth.ProviderAdminRole)
	if !ok {
		logger.Warn().Msg("user does not have Provider Admin role, access denied")
		return cutil.NewAPIErrorResponse(c, http.StatusForbidden, "User does not have Provider Admin role with org", nil)
	}

	// Validate request
	// Bind request data to API model
	apiRequest := model.APILegacyMachineValidationTestCreateRequest{}
	err = c.Bind(&apiRequest)
	if err != nil {
		logger.Warn().Err(err).Msg("error binding request data into API model")
		return cutil.NewAPIErrorResponse(c, http.StatusBadRequest, "Failed to parse request data, potentially invalid structure", nil)
	}
	// Validate request attributes
	verr := apiRequest.Validate()
	if verr != nil {
		logger.Warn().Err(verr).Msg("error validating MachineValidationTest creation request data")
		return cutil.NewAPIErrorResponse(c, http.StatusBadRequest, "Error validating MachineValidationTest creation request data", verr)
	}

	// Check that infrastructureProvider exists in org
	ip, err := common.GetInfrastructureProviderForOrg(ctx, nil, handler.dbSession, org)
	if err != nil {
		logger.Warn().Err(err).Msg("error getting infrastructure provider for org")
		return cutil.NewAPIErrorResponse(c, http.StatusBadRequest, "Failed to retrieve Infrastructure Provider for org", nil)
	}

	// Validate the site for which this test is being created
	site, err := common.GetSiteFromIDString(ctx, nil, siteID, handler.dbSession)
	if err != nil {
		logger.Warn().Err(err).Str("Site ID", siteID).Msg("error getting site from request")
		return cutil.NewAPIErrorResponse(c, http.StatusBadRequest, "Error retrieving Site in request", nil)
	}
	// verify site's infrastructure provider matches org's infrastructure provider
	if site.InfrastructureProviderID != ip.ID {
		return cutil.NewAPIErrorResponse(c, http.StatusBadRequest, "Site specified in request doesn't belong to current org's Provider", nil)
	}

	// Get the temporal client for the site we are working with
	temporalClient, err := handler.scp.GetClientByID(site.ID)
	if err != nil {
		logger.Error().Err(err).Msg("failed to retrieve Temporal client for Site")
		return cutil.NewAPIErrorResponse(c, http.StatusInternalServerError, "Failed to retrieve client for Site", nil)
	}

	// create workflow
	createWorkflowOptions := tclient.StartWorkflowOptions{
		ID:                       "machine-validation-test-create-" + apiRequest.Name,
		WorkflowExecutionTimeout: cutil.WorkflowExecutionTimeout,
		TaskQueue:                queue.SiteTaskQueue,
	}
	// build protobuf create request
	createProtoRequest := apiRequest.ToProto()

	logger.Info().Msg("triggering MachineValidationTest create workflow")

	createCtx, cancel := context.WithTimeout(ctx, cutil.WorkflowContextTimeout)
	defer cancel()

	// Trigger Site workflow
	createWorkflowRun, err := temporalClient.ExecuteWorkflow(createCtx, createWorkflowOptions, "AddMachineValidationTest", createProtoRequest)
	if err != nil {
		logger.Error().Err(err).Msg("failed to synchronously start Temporal workflow to create MachineValidationTest")
		return cutil.NewAPIErrorResponse(c, http.StatusInternalServerError, fmt.Sprintf("Failed to start sync workflow to create MachineValidationTest on Site: %s", err), nil)
	}
	createWorkflowID := createWorkflowRun.GetID()
	logger.Info().Str("Workflow ID", createWorkflowID).Msg("executed synchronous create MachineValidationTest workflow")

	// Execute create workflow synchronously
	var createProtoResponse *corev1.MachineValidationTestAddUpdateResponse
	err = createWorkflowRun.Get(createCtx, &createProtoResponse)

	if err != nil {
		var timeoutErr *tp.TimeoutError
		if errors.As(err, &timeoutErr) || errors.Is(err, context.DeadlineExceeded) || createCtx.Err() != nil {
			return common.TerminateWorkflowOnTimeOut(c, logger, temporalClient, createWorkflowID, err, "MachineValidationTest", "AddMachineValidationTest")
		}
		logger.Error().Err(err).Msg("failed to synchronously execute Temporal workflow to create MachineValidationTest")
		return cutil.NewAPIErrorResponse(c, http.StatusInternalServerError, fmt.Sprintf("Failed to execute sync workflow to create MachineValidationTest on Site: %s", err), nil)
	}

	logger.Info().Str("Workflow ID", createWorkflowID).Msg("completed synchronous create MachineValidationTest workflow")

	// get newly created test
	createdTest, err := getMachineValidationTest(ctx, c, logger, temporalClient, createProtoResponse.GetTestId(), createProtoResponse.GetVersion())
	if err != nil {
		logger.Error().Err(err).Msg("failed to synchronously execute Temporal workflow to get MachineValidationTest")
		return err
	}

	// Create response
	apiObject := model.NewAPIMachineValidationTest(createdTest)
	logger.Info().Msg("finishing API handler")
	return c.JSON(http.StatusCreated, apiObject)
}

// LegacyUpdateMachineValidationTestHandler serves the deprecated Site-scoped test update route.
type LegacyUpdateMachineValidationTestHandler struct {
	dbSession *cdb.Session
	tc        tclient.Client
	scp       *sc.ClientPool
	cfg       *config.Config
}

// NewLegacyUpdateMachineValidationTestHandler returns a new LegacyUpdateMachineValidationTestHandler.
func NewLegacyUpdateMachineValidationTestHandler(dbSession *cdb.Session, tc tclient.Client, scp *sc.ClientPool, cfg *config.Config) LegacyUpdateMachineValidationTestHandler {
	return LegacyUpdateMachineValidationTestHandler{
		dbSession: dbSession,
		tc:        tc,
		scp:       scp,
		cfg:       cfg,
	}
}

func (handler LegacyUpdateMachineValidationTestHandler) Handle(c echo.Context) error {
	org, dbUser, ctx, logger, handlerSpan := common.SetupHandler("MachineValidationTest", "Update", c)
	if handlerSpan != nil {
		defer handlerSpan.End()
	}
	if dbUser == nil {
		return cutil.NewAPIErrorResponse(c, http.StatusInternalServerError, "Failed to retrieve current user", nil)
	}
	siteID := c.Param("siteID")

	// Validate org
	ok, err := auth.ValidateOrgMembership(dbUser, org)
	if !ok {
		if err != nil {
			logger.Error().Err(err).Msg("error validating org membership for User in request")
		} else {
			logger.Warn().Msg("could not validate org membership for user, access denied")
		}
		return cutil.NewAPIErrorResponse(c, http.StatusForbidden, fmt.Sprintf("Failed to validate membership for org: %s", org), nil)
	}

	// Validate role, only Provider Admins are allowed to update MachineValidationTest
	ok = auth.ValidateUserRoles(dbUser, org, nil, auth.ProviderAdminRole)
	if !ok {
		logger.Warn().Msg("user does not have Provider Admin role, access denied")
		return cutil.NewAPIErrorResponse(c, http.StatusForbidden, "User does not have Provider Admin role with org", nil)
	}

	// get ID of the test
	testID := c.Param("id")
	cotel.SetAttribute(handlerSpan, attribute.String("machine_validation_test_id", testID))
	testVersion := c.Param("version")
	cotel.SetAttribute(handlerSpan, attribute.String("machine_validation_test_version", testVersion))

	// Validate request
	// Bind request data to API model
	apiRequest := model.APILegacyMachineValidationTestUpdateRequest{}
	err = c.Bind(&apiRequest)
	if err != nil {
		logger.Warn().Err(err).Msg("error binding request data into API model")
		return cutil.NewAPIErrorResponse(c, http.StatusBadRequest, "Failed to parse request data, potentially invalid structure", nil)
	}

	// Check that infrastructureProvider exists in org
	ip, err := common.GetInfrastructureProviderForOrg(ctx, nil, handler.dbSession, org)
	if err != nil {
		logger.Warn().Err(err).Msg("error getting infrastructure provider for org")
		return cutil.NewAPIErrorResponse(c, http.StatusBadRequest, "Failed to retrieve Infrastructure Provider for org", nil)
	}

	// Validate the site for which this test is being updated
	site, err := common.GetSiteFromIDString(ctx, nil, siteID, handler.dbSession)
	if err != nil {
		logger.Warn().Err(err).Str("Site ID", siteID).Msg("error getting site from request")
		return cutil.NewAPIErrorResponse(c, http.StatusBadRequest, "Error retrieving Site in request", nil)
	}
	// verify site's infrastructure provider matches org's infrastructure provider
	if site.InfrastructureProviderID != ip.ID {
		return cutil.NewAPIErrorResponse(c, http.StatusBadRequest, "Site specified in request doesn't belong to current org's Provider", nil)
	}

	// Get the temporal client for the site we are working with
	temporalClient, err := handler.scp.GetClientByID(site.ID)
	if err != nil {
		logger.Error().Err(err).Msg("failed to retrieve Temporal client for Site")
		return cutil.NewAPIErrorResponse(c, http.StatusInternalServerError, "Failed to retrieve client for Site", nil)
	}

	// create workflow
	updateWorkflowOptions := tclient.StartWorkflowOptions{
		ID:                       fmt.Sprintf("machine-validation-test-update-%s-%s", testID, testVersion),
		WorkflowExecutionTimeout: cutil.WorkflowExecutionTimeout,
		TaskQueue:                queue.SiteTaskQueue,
	}
	// build protobuf update request
	updateProtoRequest := apiRequest.ToProto(testID, testVersion)

	logger.Info().Msg("triggering MachineValidationTest update workflow")

	updateCtx, cancel := context.WithTimeout(ctx, cutil.WorkflowContextTimeout)
	defer cancel()

	// Trigger Site workflow
	updateWorkflowRun, err := temporalClient.ExecuteWorkflow(updateCtx, updateWorkflowOptions, "UpdateMachineValidationTest", updateProtoRequest)
	if err != nil {
		logger.Error().Err(err).Msg("failed to synchronously start Temporal workflow to update MachineValidationTest")
		return cutil.NewAPIErrorResponse(c, http.StatusInternalServerError, fmt.Sprintf("Failed to start sync workflow to update MachineValidationTest on Site: %s", err), nil)
	}
	updateWorkflowID := updateWorkflowRun.GetID()
	logger.Info().Str("Workflow ID", updateWorkflowID).Msg("executed synchronous update MachineValidationTest workflow")

	// Execute update workflow synchronously
	var updateProtoResponse *corev1.MachineValidationTestAddUpdateResponse
	err = updateWorkflowRun.Get(updateCtx, &updateProtoResponse)
	if err != nil {
		var timeoutErr *tp.TimeoutError
		if errors.As(err, &timeoutErr) || errors.Is(err, context.DeadlineExceeded) || updateCtx.Err() != nil {
			return common.TerminateWorkflowOnTimeOut(c, logger, temporalClient, updateWorkflowID, err, "MachineValidationTest", "UpdateMachineValidationTest")
		}
		logger.Error().Err(err).Msg("failed to synchronously execute Temporal workflow to update MachineValidationTest")
		return cutil.NewAPIErrorResponse(c, http.StatusInternalServerError, fmt.Sprintf("Failed to execute sync workflow to update MachineValidationTest on Site: %s", err), nil)
	}

	logger.Info().Str("Workflow ID", updateWorkflowID).Msg("completed synchronous update MachineValidationTest workflow")

	// get updated test
	updatedTest, err := getMachineValidationTest(ctx, c, logger, temporalClient, updateProtoResponse.GetTestId(), updateProtoResponse.GetVersion())
	if err != nil {
		logger.Error().Err(err).Msg("failed to synchronously execute Temporal workflow to get MachineValidationTest")
		return err
	}

	// Create response
	apiObject := model.NewAPIMachineValidationTest(updatedTest)
	logger.Info().Msg("finishing API handler")
	return c.JSON(http.StatusOK, apiObject)
}

func getMachineValidationTest(ctx context.Context, echoCtx echo.Context, logger zerolog.Logger, temporalClient tclient.Client, testID string, testVersion string) (*corev1.MachineValidationTest, error) {
	// get newly created test to be returned
	getWorkflowOptions := tclient.StartWorkflowOptions{
		ID:                       fmt.Sprintf("machine-validation-test-get-%s-%s", testID, testVersion),
		WorkflowExecutionTimeout: cutil.WorkflowExecutionTimeout,
		TaskQueue:                queue.SiteTaskQueue,
	}

	// build protobuf request
	getProtoRequest := &corev1.MachineValidationTestsGetRequest{
		TestId:  cutil.GetPtr(testID),
		Version: cutil.GetPtr(testVersion),
	}

	logger.Info().Msg("triggering MachineValidationTest get workflow")

	// Add context deadlines
	getCtx, cancel := context.WithTimeout(ctx, cutil.WorkflowContextTimeout)
	defer cancel()

	// Trigger Site workflow
	getWorkflowRun, err := temporalClient.ExecuteWorkflow(getCtx, getWorkflowOptions, "GetMachineValidationTests", getProtoRequest)
	if err != nil {
		logger.Error().Err(err).Msg("failed to synchronously start Temporal workflow to get MachineValidationTest")
		return nil, cutil.NewAPIErrorResponse(echoCtx, http.StatusInternalServerError, fmt.Sprintf("Failed to start sync workflow to get MachineValidationTest on Site: %s", err), nil)
	}

	getWorkflowID := getWorkflowRun.GetID()
	logger.Info().Str("Workflow ID", getWorkflowID).Msg("executed synchronous get MachineValidationTest workflow")

	// Execute get workflow synchronously
	var getProtoResponse *corev1.MachineValidationTestsGetResponse
	err = getWorkflowRun.Get(getCtx, &getProtoResponse)
	if err != nil {
		logger.Error().Err(err).Msg("failed to synchronously execute Temporal workflow to get MachineValidationTest")
		return nil, cutil.NewAPIErrorResponse(echoCtx, http.StatusInternalServerError, fmt.Sprintf("Failed to execute sync workflow to get MachineValidationTest on Site: %s", err), nil)
	}

	logger.Info().Str("Workflow ID", getWorkflowID).Msg("completed synchronous get MachineValidationTest workflow")

	if len(getProtoResponse.Tests) != 1 {
		logger.Error().Err(err).Msgf("expected to get 1 MachineValidationTest and instead got %d", len(getProtoResponse.Tests))
		return nil, cutil.NewAPIErrorResponse(echoCtx, http.StatusInternalServerError, fmt.Sprintf("Expected to get 1 MachineValidationTest from Site and instead got %d", len(getProtoResponse.Tests)), nil)
	}
	return getProtoResponse.Tests[0], nil
}

// LegacyGetAllMachineValidationTestHandler serves the deprecated Site-scoped test list route.
type LegacyGetAllMachineValidationTestHandler struct {
	dbSession *cdb.Session
	tc        tclient.Client
	scp       *sc.ClientPool
	cfg       *config.Config
}

// NewLegacyGetAllMachineValidationTestHandler returns a new LegacyGetAllMachineValidationTestHandler.
func NewLegacyGetAllMachineValidationTestHandler(dbSession *cdb.Session, tc tclient.Client, scp *sc.ClientPool, cfg *config.Config) LegacyGetAllMachineValidationTestHandler {
	return LegacyGetAllMachineValidationTestHandler{
		dbSession: dbSession,
		tc:        tc,
		scp:       scp,
		cfg:       cfg,
	}
}

func (handler LegacyGetAllMachineValidationTestHandler) Handle(c echo.Context) error {
	org, dbUser, ctx, logger, handlerSpan := common.SetupHandler("MachineValidationTest", "GetAll", c)
	if handlerSpan != nil {
		defer handlerSpan.End()
	}
	if dbUser == nil {
		return cutil.NewAPIErrorResponse(c, http.StatusInternalServerError, "Failed to retrieve current user", nil)
	}
	siteID := c.Param("siteID")

	// Validate org
	ok, err := auth.ValidateOrgMembership(dbUser, org)
	if !ok {
		if err != nil {
			logger.Error().Err(err).Msg("error validating org membership for User in request")
		} else {
			logger.Warn().Msg("could not validate org membership for user, access denied")
		}
		return cutil.NewAPIErrorResponse(c, http.StatusForbidden, fmt.Sprintf("Failed to validate membership for org: %s", org), nil)
	}

	// Validate role, only Provider Admins are allowed to update MachineValidationTest
	ok = auth.ValidateUserRoles(dbUser, org, nil, auth.ProviderAdminRole)
	if !ok {
		logger.Warn().Msg("user does not have Provider Admin role, access denied")
		return cutil.NewAPIErrorResponse(c, http.StatusForbidden, "User does not have Provider Admin role with org", nil)
	}

	// get filter query params
	filter := model.APILegacyMachineValidationTestsFilter{}
	if err := c.Bind(&filter); err != nil {
		logger.Warn().Err(err).Msg("error binding query data into API model")
		return cutil.NewAPIErrorResponse(c, http.StatusBadRequest, "Failed to parse query data, potentially invalid structure", nil)
	}

	// Check that infrastructureProvider exists in org
	ip, err := common.GetInfrastructureProviderForOrg(ctx, nil, handler.dbSession, org)
	if err != nil {
		logger.Warn().Err(err).Msg("error getting infrastructure provider for org")
		return cutil.NewAPIErrorResponse(c, http.StatusBadRequest, "Failed to retrieve Infrastructure Provider for org", nil)
	}

	// Validate the site for which we query tests
	site, err := common.GetSiteFromIDString(ctx, nil, siteID, handler.dbSession)
	if err != nil {
		logger.Warn().Err(err).Str("Site ID", siteID).Msg("error getting site from request")
		return cutil.NewAPIErrorResponse(c, http.StatusBadRequest, "Error retrieving Site in request", nil)
	}
	// verify site's infrastructure provider matches org's infrastructure provider
	if site.InfrastructureProviderID != ip.ID {
		return cutil.NewAPIErrorResponse(c, http.StatusBadRequest, "Site specified in request doesn't belong to current org's Provider", nil)
	}

	// Get the temporal client for the site we are working with
	temporalClient, err := handler.scp.GetClientByID(site.ID)
	if err != nil {
		logger.Error().Err(err).Msg("failed to retrieve Temporal client for Site")
		return cutil.NewAPIErrorResponse(c, http.StatusInternalServerError, "Failed to retrieve client for Site", nil)
	}

	// create workflow
	getWorkflowOptions := tclient.StartWorkflowOptions{
		ID:                       "machine-validation-test-getall",
		WorkflowExecutionTimeout: cutil.WorkflowExecutionTimeout,
		TaskQueue:                queue.SiteTaskQueue,
	}
	// build protobuf update request
	getProtoRequest := filter.ToProto()

	logger.Info().Msg("triggering MachineValidationTest get workflow")

	updateCtx, cancel := context.WithTimeout(ctx, cutil.WorkflowContextTimeout)
	defer cancel()

	// Trigger Site workflow
	getWorkflowRun, err := temporalClient.ExecuteWorkflow(updateCtx, getWorkflowOptions, "GetMachineValidationTests", getProtoRequest)
	if err != nil {
		logger.Error().Err(err).Msg("failed to synchronously start Temporal workflow to get MachineValidationTests")
		return cutil.NewAPIErrorResponse(c, http.StatusInternalServerError, fmt.Sprintf("Failed to start sync workflow to get MachineValidationTests on Site: %s", err), nil)
	}
	getWorkflowID := getWorkflowRun.GetID()
	logger.Info().Str("Workflow ID", getWorkflowID).Msg("executed synchronous get MachineValidationTests workflow")

	// Execute get workflow synchronously
	var getProtoResponse *corev1.MachineValidationTestsGetResponse
	err = getWorkflowRun.Get(updateCtx, &getProtoResponse)
	if err != nil {
		var timeoutErr *tp.TimeoutError
		if errors.As(err, &timeoutErr) || errors.Is(err, context.DeadlineExceeded) || updateCtx.Err() != nil {
			return common.TerminateWorkflowOnTimeOut(c, logger, temporalClient, getWorkflowID, err, "MachineValidationTest", "UpdateMachineValidationTest")
		}
		logger.Error().Err(err).Msg("failed to synchronously execute Temporal workflow to get MachineValidationTests")
		return cutil.NewAPIErrorResponse(c, http.StatusInternalServerError, fmt.Sprintf("Failed to execute sync workflow to get MachineValidationTests on Site: %s", err), nil)
	}

	logger.Info().Str("Workflow ID", getWorkflowID).Msg("completed synchronous get MachineValidationTests workflow")

	// Create response
	var response []*model.APIMachineValidationTest
	for _, proto := range getProtoResponse.GetTests() {
		response = append(response, model.NewAPIMachineValidationTest(proto))
	}
	logger.Info().Msg("finishing API handler")
	return c.JSON(http.StatusOK, response)
}

// LegacyGetMachineValidationTestHandler serves the deprecated Site-scoped single test route.
type LegacyGetMachineValidationTestHandler struct {
	dbSession *cdb.Session
	tc        tclient.Client
	scp       *sc.ClientPool
	cfg       *config.Config
}

// NewLegacyGetMachineValidationTestHandler returns a new LegacyGetMachineValidationTestHandler.
func NewLegacyGetMachineValidationTestHandler(dbSession *cdb.Session, tc tclient.Client, scp *sc.ClientPool, cfg *config.Config) LegacyGetMachineValidationTestHandler {
	return LegacyGetMachineValidationTestHandler{
		dbSession: dbSession,
		tc:        tc,
		scp:       scp,
		cfg:       cfg,
	}
}

func (handler LegacyGetMachineValidationTestHandler) Handle(c echo.Context) error {
	org, dbUser, ctx, logger, handlerSpan := common.SetupHandler("MachineValidationTest", "Get", c)
	if handlerSpan != nil {
		defer handlerSpan.End()
	}
	if dbUser == nil {
		return cutil.NewAPIErrorResponse(c, http.StatusInternalServerError, "Failed to retrieve current user", nil)
	}
	siteID := c.Param("siteID")

	// Validate org
	ok, err := auth.ValidateOrgMembership(dbUser, org)
	if !ok {
		if err != nil {
			logger.Error().Err(err).Msg("error validating org membership for User in request")
		} else {
			logger.Warn().Msg("could not validate org membership for user, access denied")
		}
		return cutil.NewAPIErrorResponse(c, http.StatusForbidden, fmt.Sprintf("Failed to validate membership for org: %s", org), nil)
	}

	// Validate role, only Provider Admins are allowed to update MachineValidationTest
	ok = auth.ValidateUserRoles(dbUser, org, nil, auth.ProviderAdminRole)
	if !ok {
		logger.Warn().Msg("user does not have Provider Admin role, access denied")
		return cutil.NewAPIErrorResponse(c, http.StatusForbidden, "User does not have Provider Admin role with org", nil)
	}

	// get ID of the test
	testID := c.Param("id")
	cotel.SetAttribute(handlerSpan, attribute.String("machine_validation_test_id", testID))
	testVersion := c.Param("version")
	cotel.SetAttribute(handlerSpan, attribute.String("machine_validation_test_version", testVersion))

	// Check that infrastructureProvider exists in org
	ip, err := common.GetInfrastructureProviderForOrg(ctx, nil, handler.dbSession, org)
	if err != nil {
		logger.Warn().Err(err).Msg("error getting infrastructure provider for org")
		return cutil.NewAPIErrorResponse(c, http.StatusBadRequest, "Failed to retrieve Infrastructure Provider for org", nil)
	}

	// Validate the site for which we query tests
	site, err := common.GetSiteFromIDString(ctx, nil, siteID, handler.dbSession)
	if err != nil {
		logger.Warn().Err(err).Str("Site ID", siteID).Msg("error getting site from request")
		return cutil.NewAPIErrorResponse(c, http.StatusBadRequest, "Error retrieving Site in request", nil)
	}
	// verify site's infrastructure provider matches org's infrastructure provider
	if site.InfrastructureProviderID != ip.ID {
		return cutil.NewAPIErrorResponse(c, http.StatusBadRequest, "Site specified in request doesn't belong to current org's Provider", nil)
	}

	// Get the temporal client for the site we are working with
	temporalClient, err := handler.scp.GetClientByID(site.ID)
	if err != nil {
		logger.Error().Err(err).Msg("failed to retrieve Temporal client for Site")
		return cutil.NewAPIErrorResponse(c, http.StatusInternalServerError, "Failed to retrieve client for Site", nil)
	}

	// create workflow
	getWorkflowOptions := tclient.StartWorkflowOptions{
		ID:                       fmt.Sprintf("machine-validation-test-get-%s-%s", testID, testVersion),
		WorkflowExecutionTimeout: cutil.WorkflowExecutionTimeout,
		TaskQueue:                queue.SiteTaskQueue,
	}
	// build protobuf update request
	getProtoRequest := &corev1.MachineValidationTestsGetRequest{
		TestId:  &testID,
		Version: &testVersion,
	}

	logger.Info().Msg("triggering MachineValidationTest get workflow")

	updateCtx, cancel := context.WithTimeout(ctx, cutil.WorkflowContextTimeout)
	defer cancel()

	// Trigger Site workflow
	getWorkflowRun, err := temporalClient.ExecuteWorkflow(updateCtx, getWorkflowOptions, "GetMachineValidationTests", getProtoRequest)
	if err != nil {
		logger.Error().Err(err).Msg("failed to synchronously start Temporal workflow to get MachineValidationTests")
		return cutil.NewAPIErrorResponse(c, http.StatusInternalServerError, fmt.Sprintf("Failed to start sync workflow to get MachineValidationTests on Site: %s", err), nil)
	}
	getWorkflowID := getWorkflowRun.GetID()
	logger.Info().Str("Workflow ID", getWorkflowID).Msg("executed synchronous get MachineValidationTests workflow")

	// Execute get workflow synchronously
	var getProtoResponse *corev1.MachineValidationTestsGetResponse
	err = getWorkflowRun.Get(updateCtx, &getProtoResponse)
	if err != nil {
		var timeoutErr *tp.TimeoutError
		if errors.As(err, &timeoutErr) || errors.Is(err, context.DeadlineExceeded) || updateCtx.Err() != nil {
			return common.TerminateWorkflowOnTimeOut(c, logger, temporalClient, getWorkflowID, err, "MachineValidationTest", "UpdateMachineValidationTest")
		}
		logger.Error().Err(err).Msg("failed to synchronously execute Temporal workflow to get MachineValidationTests")
		return cutil.NewAPIErrorResponse(c, http.StatusInternalServerError, fmt.Sprintf("Failed to execute sync workflow to get MachineValidationTests on Site: %s", err), nil)
	}

	logger.Info().Str("Workflow ID", getWorkflowID).Msg("completed synchronous get MachineValidationTests workflow")

	if len(getProtoResponse.Tests) == 0 {
		logger.Error().Err(err).Msg("expected to get 1 MachineValidationTest and instead got 0")
		return cutil.NewAPIErrorResponse(c, http.StatusNotFound, "No MachineValidationTest found", nil)
	} else if len(getProtoResponse.Tests) > 1 {
		logger.Error().Err(err).Msgf("expected to get 1 MachineValidationTest and instead got %d", len(getProtoResponse.Tests))
		return cutil.NewAPIErrorResponse(c, http.StatusInternalServerError, "More than one MachineValidationTest found", nil)
	}

	// Create response
	logger.Info().Msg("finishing API handler")
	return c.JSON(http.StatusOK, model.NewAPIMachineValidationTest(getProtoResponse.Tests[0]))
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

// GetMachineValidationResultsHandler is the API Handler to get MachineValidationResults
type GetMachineValidationResultsHandler struct {
	dbSession *cdb.Session
	tc        tclient.Client
	scp       *sc.ClientPool
	cfg       *config.Config
}

// NewGetMachineValidationResultsHandler initializes and returns a new handler to get MachineValidationResults
func NewGetMachineValidationResultsHandler(dbSession *cdb.Session, tc tclient.Client, scp *sc.ClientPool, cfg *config.Config) GetMachineValidationResultsHandler {
	return GetMachineValidationResultsHandler{
		dbSession: dbSession,
		tc:        tc,
		scp:       scp,
		cfg:       cfg,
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

	// Get the temporal client for the site we are working with
	temporalClient, err := handler.scp.GetClientByID(site.ID)
	if err != nil {
		logger.Error().Err(err).Msg("failed to retrieve Temporal client for Site")
		return cutil.NewAPIErrorResponse(c, http.StatusInternalServerError, "Failed to retrieve client for Site", nil)
	}

	// create workflow
	getWorkflowOptions := tclient.StartWorkflowOptions{
		ID:                       "machine-validation-result-get-" + machineID,
		WorkflowExecutionTimeout: cutil.WorkflowExecutionTimeout,
		TaskQueue:                queue.SiteTaskQueue,
	}
	// build protobuf request
	getProtoRequest := &corev1.MachineValidationGetRequest{
		MachineId:      &corev1.MachineId{Id: machineID},
		IncludeHistory: true,
	}

	logger.Info().Msg("triggering MachineValidationResult get workflow")

	updateCtx, cancel := context.WithTimeout(ctx, cutil.WorkflowContextTimeout)
	defer cancel()

	// Trigger Site workflow
	getWorkflowRun, err := temporalClient.ExecuteWorkflow(updateCtx, getWorkflowOptions, "GetMachineValidationResults", getProtoRequest)
	if err != nil {
		logger.Error().Err(err).Msg("failed to synchronously start Temporal workflow to get MachineValidationResults")
		return cutil.NewAPIErrorResponse(c, http.StatusInternalServerError, fmt.Sprintf("Failed to start sync workflow to get MachineValidationResults on Site: %s", err), nil)
	}
	getWorkflowID := getWorkflowRun.GetID()
	logger.Info().Str("Workflow ID", getWorkflowID).Msg("executed synchronous get MachineValidationResults workflow")

	// Execute get workflow synchronously
	var getProtoResponse *corev1.MachineValidationResultList
	err = getWorkflowRun.Get(updateCtx, &getProtoResponse)
	if err != nil {
		var timeoutErr *tp.TimeoutError
		if errors.As(err, &timeoutErr) || errors.Is(err, context.DeadlineExceeded) || updateCtx.Err() != nil {
			return common.TerminateWorkflowOnTimeOut(c, logger, temporalClient, getWorkflowID, err, "MachineValidationResult", "GetMachineValidationResults")
		}
		logger.Error().Err(err).Msg("failed to synchronously execute Temporal workflow to get MachineValidationResults")
		return cutil.NewAPIErrorResponse(c, http.StatusInternalServerError, fmt.Sprintf("Failed to execute sync workflow to get MachineValidationResults on Site: %s", err), nil)
	}

	logger.Info().Str("Workflow ID", getWorkflowID).Msg("completed synchronous get MachineValidationResults workflow")

	// Create response
	response := make([]*model.APIMachineValidationResult, 0, len(getProtoResponse.GetResults()))
	for _, proto := range getProtoResponse.GetResults() {
		response = append(response, model.NewAPIMachineValidationResult(proto, isProvider))
	}
	logger.Info().Msg("finishing API handler")
	return c.JSON(http.StatusOK, response)
}

// GetAllMachineValidationRunHandler is the API Handler to get all MachineValidationRuns
type GetAllMachineValidationRunHandler struct {
	dbSession *cdb.Session
	tc        tclient.Client
	scp       *sc.ClientPool
	cfg       *config.Config
}

// NewGetAllMachineValidationRunHandler initializes and returns a new handler to get all MachineValidationRuns
func NewGetAllMachineValidationRunHandler(dbSession *cdb.Session, tc tclient.Client, scp *sc.ClientPool, cfg *config.Config) GetAllMachineValidationRunHandler {
	return GetAllMachineValidationRunHandler{
		dbSession: dbSession,
		tc:        tc,
		scp:       scp,
		cfg:       cfg,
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

	// Get the temporal client for the site we are working with
	temporalClient, err := handler.scp.GetClientByID(site.ID)
	if err != nil {
		logger.Error().Err(err).Msg("failed to retrieve Temporal client for Site")
		return cutil.NewAPIErrorResponse(c, http.StatusInternalServerError, "Failed to retrieve client for Site", nil)
	}

	// create workflow
	getWorkflowOptions := tclient.StartWorkflowOptions{
		ID:                       "machine-validation-run-get-" + machineID,
		WorkflowExecutionTimeout: cutil.WorkflowExecutionTimeout,
		TaskQueue:                queue.SiteTaskQueue,
	}
	// build protobuf request
	getProtoRequest := &corev1.MachineValidationRunListGetRequest{
		MachineId:      &corev1.MachineId{Id: machineID},
		IncludeHistory: true,
	}

	logger.Info().Msg("triggering MachineValidationRun get workflow")

	updateCtx, cancel := context.WithTimeout(ctx, cutil.WorkflowContextTimeout)
	defer cancel()

	// Trigger Site workflow
	getWorkflowRun, err := temporalClient.ExecuteWorkflow(updateCtx, getWorkflowOptions, "GetMachineValidationRuns", getProtoRequest)
	if err != nil {
		logger.Error().Err(err).Msg("failed to synchronously start Temporal workflow to get MachineValidationRuns")
		return cutil.NewAPIErrorResponse(c, http.StatusInternalServerError, fmt.Sprintf("Failed to start sync workflow to get MachineValidationRuns on Site: %s", err), nil)
	}
	getWorkflowID := getWorkflowRun.GetID()
	logger.Info().Str("Workflow ID", getWorkflowID).Msg("executed synchronous get MachineValidationRuns workflow")

	// Execute get workflow synchronously
	var getProtoResponse *corev1.MachineValidationRunList
	err = getWorkflowRun.Get(updateCtx, &getProtoResponse)
	if err != nil {
		var timeoutErr *tp.TimeoutError
		if errors.As(err, &timeoutErr) || errors.Is(err, context.DeadlineExceeded) || updateCtx.Err() != nil {
			return common.TerminateWorkflowOnTimeOut(c, logger, temporalClient, getWorkflowID, err, "MachineValidationRun", "GetMachineValidationRuns")
		}
		logger.Error().Err(err).Msg("failed to synchronously execute Temporal workflow to get MachineValidationRuns")
		return cutil.NewAPIErrorResponse(c, http.StatusInternalServerError, fmt.Sprintf("Failed to execute sync workflow to get MachineValidationRuns on Site: %s", err), nil)
	}

	logger.Info().Str("Workflow ID", getWorkflowID).Msg("completed synchronous get MachineValidationRuns workflow")

	// Create response
	response := make([]*model.APIMachineValidationRun, 0, len(getProtoResponse.GetRuns()))
	for _, proto := range getProtoResponse.GetRuns() {
		response = append(response, model.NewAPIMachineValidationRun(proto))
	}
	logger.Info().Msg("finishing API handler")
	return c.JSON(http.StatusOK, response)
}

// GetAllMachineValidationExternalConfigHandler is the API Handler to get all MachineValidationExternalConfigs
type GetAllMachineValidationExternalConfigHandler struct {
	dbSession *cdb.Session
	tc        tclient.Client
	scp       *sc.ClientPool
	cfg       *config.Config
}

// NewGetAllMachineValidationExternalConfigHandler initializes and returns a new handler to get all MachineValidationExternalConfigs
func NewGetAllMachineValidationExternalConfigHandler(dbSession *cdb.Session, tc tclient.Client, scp *sc.ClientPool, cfg *config.Config) GetAllMachineValidationExternalConfigHandler {
	return GetAllMachineValidationExternalConfigHandler{
		dbSession: dbSession,
		tc:        tc,
		scp:       scp,
		cfg:       cfg,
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
	if dbUser == nil {
		return cutil.NewAPIErrorResponse(c, http.StatusInternalServerError, "Failed to retrieve current user", nil)
	}
	siteID := c.Param("siteID")

	// Validate org
	ok, err := auth.ValidateOrgMembership(dbUser, org)
	if !ok {
		if err != nil {
			logger.Error().Err(err).Msg("error validating org membership for User in request")
		} else {
			logger.Warn().Msg("could not validate org membership for user, access denied")
		}
		return cutil.NewAPIErrorResponse(c, http.StatusForbidden, fmt.Sprintf("Failed to validate membership for org: %s", org), nil)
	}

	// Validate role, only Provider Admins are allowed
	ok = auth.ValidateUserRoles(dbUser, org, nil, auth.ProviderAdminRole)
	if !ok {
		logger.Warn().Msg("user does not have Provider Admin role, access denied")
		return cutil.NewAPIErrorResponse(c, http.StatusForbidden, "User does not have Provider Admin role with org", nil)
	}

	// Check that infrastructureProvider exists in org
	ip, err := common.GetInfrastructureProviderForOrg(ctx, nil, handler.dbSession, org)
	if err != nil {
		logger.Warn().Err(err).Msg("error getting infrastructure provider for org")
		return cutil.NewAPIErrorResponse(c, http.StatusBadRequest, "Failed to retrieve Infrastructure Provider for org", nil)
	}

	// Validate the site for which we query tests
	site, err := common.GetSiteFromIDString(ctx, nil, siteID, handler.dbSession)
	if err != nil {
		logger.Warn().Err(err).Str("Site ID", siteID).Msg("error getting site from request")
		return cutil.NewAPIErrorResponse(c, http.StatusBadRequest, "Error retrieving Site in request", nil)
	}
	// verify site's infrastructure provider matches org's infrastructure provider
	if site.InfrastructureProviderID != ip.ID {
		return cutil.NewAPIErrorResponse(c, http.StatusBadRequest, "Site specified in request doesn't belong to current org's Provider", nil)
	}

	// Get the temporal client for the site we are working with
	temporalClient, err := handler.scp.GetClientByID(site.ID)
	if err != nil {
		logger.Error().Err(err).Msg("failed to retrieve Temporal client for Site")
		return cutil.NewAPIErrorResponse(c, http.StatusInternalServerError, "Failed to retrieve client for Site", nil)
	}

	// create workflow
	getWorkflowOptions := tclient.StartWorkflowOptions{
		ID:                       "machine-validation-ext-config-get-all",
		WorkflowExecutionTimeout: cutil.WorkflowExecutionTimeout,
		TaskQueue:                queue.SiteTaskQueue,
	}
	// build protobuf request
	getProtoRequest := &corev1.GetMachineValidationExternalConfigsRequest{}

	logger.Info().Msg("triggering MachineValidationRun get workflow")

	updateCtx, cancel := context.WithTimeout(ctx, cutil.WorkflowContextTimeout)
	defer cancel()

	// Trigger Site workflow
	getWorkflowRun, err := temporalClient.ExecuteWorkflow(updateCtx, getWorkflowOptions, "GetMachineValidationExternalConfigs", getProtoRequest)
	if err != nil {
		logger.Error().Err(err).Msg("failed to synchronously start Temporal workflow to get MachineValidationExternalConfigs")
		return cutil.NewAPIErrorResponse(c, http.StatusInternalServerError, fmt.Sprintf("Failed to start sync workflow to get Machine Validation External Configs on Site: %s", err), nil)
	}
	getWorkflowID := getWorkflowRun.GetID()
	logger.Info().Str("Workflow ID", getWorkflowID).Msg("executed synchronous get MachineValidationExternalConfigs workflow")

	// Execute get workflow synchronously
	var getProtoResponse *corev1.GetMachineValidationExternalConfigsResponse
	err = getWorkflowRun.Get(updateCtx, &getProtoResponse)
	if err != nil {
		var timeoutErr *tp.TimeoutError
		if errors.As(err, &timeoutErr) || errors.Is(err, context.DeadlineExceeded) || updateCtx.Err() != nil {
			return common.TerminateWorkflowOnTimeOut(c, logger, temporalClient, getWorkflowID, err, "MachineValidationExternalConfig", "GetMachineValidationExternalConfigs")
		}
		logger.Error().Err(err).Msg("failed to synchronously execute Temporal workflow to get MachineValidationExternalConfigs")
		return cutil.NewAPIErrorResponse(c, http.StatusInternalServerError, fmt.Sprintf("Failed to execute sync workflow to get Machine Validation External Config on Site: %s", err), nil)
	}

	logger.Info().Str("Workflow ID", getWorkflowID).Msg("completed synchronous get MachineValidationExternalConfigs workflow")

	// Create response
	var response []*model.APIMachineValidationExternalConfig
	for _, proto := range getProtoResponse.GetConfigs() {
		response = append(response, model.NewAPIMachineValidationExternalConfig(proto))
	}
	logger.Info().Msg("finishing API handler")
	return c.JSON(http.StatusOK, response)
}

// GetMachineValidationExternalConfigHandler is the API Handler to get MachineValidationExternalConfig
type GetMachineValidationExternalConfigHandler struct {
	dbSession *cdb.Session
	tc        tclient.Client
	scp       *sc.ClientPool
	cfg       *config.Config
}

// NewGetMachineValidationExternalConfigHandler initializes and returns a new handler to get MachineValidationTest
func NewGetMachineValidationExternalConfigHandler(dbSession *cdb.Session, tc tclient.Client, scp *sc.ClientPool, cfg *config.Config) GetMachineValidationExternalConfigHandler {
	return GetMachineValidationExternalConfigHandler{
		dbSession: dbSession,
		tc:        tc,
		scp:       scp,
		cfg:       cfg,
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
	if dbUser == nil {
		return cutil.NewAPIErrorResponse(c, http.StatusInternalServerError, "Failed to retrieve current user", nil)
	}
	siteID := c.Param("siteID")

	// Validate org
	ok, err := auth.ValidateOrgMembership(dbUser, org)
	if !ok {
		if err != nil {
			logger.Error().Err(err).Msg("error validating org membership for User in request")
		} else {
			logger.Warn().Msg("could not validate org membership for user, access denied")
		}
		return cutil.NewAPIErrorResponse(c, http.StatusForbidden, fmt.Sprintf("Failed to validate membership for org: %s", org), nil)
	}

	// Validate role, only Provider Admins are allowed to update MachineValidationTest
	ok = auth.ValidateUserRoles(dbUser, org, nil, auth.ProviderAdminRole)
	if !ok {
		logger.Warn().Msg("user does not have Provider Admin role, access denied")
		return cutil.NewAPIErrorResponse(c, http.StatusForbidden, "User does not have Provider Admin role with org", nil)
	}

	// get ID of the test
	cfgName := c.Param("cfgName")
	cotel.SetAttribute(handlerSpan, attribute.String("external_config_name", cfgName))

	// Check that infrastructureProvider exists in org
	ip, err := common.GetInfrastructureProviderForOrg(ctx, nil, handler.dbSession, org)
	if err != nil {
		logger.Warn().Err(err).Msg("error getting infrastructure provider for org")
		return cutil.NewAPIErrorResponse(c, http.StatusBadRequest, "Failed to retrieve Infrastructure Provider for org", nil)
	}

	// Validate the site for which we query tests
	site, err := common.GetSiteFromIDString(ctx, nil, siteID, handler.dbSession)
	if err != nil {
		logger.Warn().Err(err).Str("Site ID", siteID).Msg("error getting site from request")
		return cutil.NewAPIErrorResponse(c, http.StatusBadRequest, "Error retrieving Site in request", nil)
	}
	// verify site's infrastructure provider matches org's infrastructure provider
	if site.InfrastructureProviderID != ip.ID {
		return cutil.NewAPIErrorResponse(c, http.StatusBadRequest, "Site specified in request doesn't belong to current org's Provider", nil)
	}

	// Get the temporal client for the site we are working with
	temporalClient, err := handler.scp.GetClientByID(site.ID)
	if err != nil {
		logger.Error().Err(err).Msg("failed to retrieve Temporal client for Site")
		return cutil.NewAPIErrorResponse(c, http.StatusInternalServerError, "Failed to retrieve client for Site", nil)
	}

	// create workflow
	getWorkflowOptions := tclient.StartWorkflowOptions{
		ID:                       fmt.Sprintf("machine-validation-ext-cfg-get-%s", cfgName),
		WorkflowExecutionTimeout: cutil.WorkflowExecutionTimeout,
		TaskQueue:                queue.SiteTaskQueue,
	}
	// build protobuf update request
	getProtoRequest := &corev1.GetMachineValidationExternalConfigsRequest{
		Names: []string{cfgName},
	}

	logger.Info().Msg("triggering MachineValidationExternalConfig get workflow")

	updateCtx, cancel := context.WithTimeout(ctx, cutil.WorkflowContextTimeout)
	defer cancel()

	// Trigger Site workflow
	getWorkflowRun, err := temporalClient.ExecuteWorkflow(updateCtx, getWorkflowOptions, "GetMachineValidationExternalConfigs", getProtoRequest)
	if err != nil {
		logger.Error().Err(err).Msg("failed to synchronously start Temporal workflow to get MachineValidationExternalConfig")
		return cutil.NewAPIErrorResponse(c, http.StatusInternalServerError, fmt.Sprintf("Failed to start sync workflow to get Machine Validation External Config on Site: %s", err), nil)
	}
	getWorkflowID := getWorkflowRun.GetID()
	logger.Info().Str("Workflow ID", getWorkflowID).Msg("executed synchronous get MachineValidationExternalConfig workflow")

	// Execute get workflow synchronously
	var getProtoResponse *corev1.GetMachineValidationExternalConfigsResponse
	err = getWorkflowRun.Get(updateCtx, &getProtoResponse)
	if err != nil {
		var timeoutErr *tp.TimeoutError
		if errors.As(err, &timeoutErr) || errors.Is(err, context.DeadlineExceeded) || updateCtx.Err() != nil {
			return common.TerminateWorkflowOnTimeOut(c, logger, temporalClient, getWorkflowID, err, "MachineValidationExternalConfig", "GetMachineValidationExternalConfigs")
		}
		logger.Error().Err(err).Msg("failed to synchronously execute Temporal workflow to get MachineValidationExternalConfig")
		return cutil.NewAPIErrorResponse(c, http.StatusInternalServerError, fmt.Sprintf("Failed to execute sync workflow to get Machine Validation External Config on Site: %s", err), nil)
	}

	logger.Info().Str("Workflow ID", getWorkflowID).Msg("completed synchronous get MachineValidationExternalConfig workflow")

	if len(getProtoResponse.Configs) == 0 {
		logger.Error().Err(err).Msg("expected to get 1 MachineValidationExternalConfig and instead got 0")
		return cutil.NewAPIErrorResponse(c, http.StatusNotFound, "No Machine Validation External Config found", nil)
	} else if len(getProtoResponse.Configs) > 1 {
		logger.Error().Err(err).Msgf("expected to get 1 MachineValidationExternalConfig and instead got %d", len(getProtoResponse.Configs))
		return cutil.NewAPIErrorResponse(c, http.StatusInternalServerError, "More than one Machine Validation External Config found", nil)
	}

	// Create response
	logger.Info().Msg("finishing API handler")
	return c.JSON(http.StatusOK, model.NewAPIMachineValidationExternalConfig(getProtoResponse.Configs[0]))
}

// CreateMachineValidationExternalConfigHandler is the API Handler for creating new MachineValidationExternalConfig
type CreateMachineValidationExternalConfigHandler struct {
	dbSession *cdb.Session
	tc        tclient.Client
	scp       *sc.ClientPool
	cfg       *config.Config
}

// NewCreateMachineValidationExternalConfigHandler initializes and returns a new handler for creating MachineValidationExternalConfig
func NewCreateMachineValidationExternalConfigHandler(dbSession *cdb.Session, tc tclient.Client, scp *sc.ClientPool, cfg *config.Config) CreateMachineValidationExternalConfigHandler {
	return CreateMachineValidationExternalConfigHandler{
		dbSession: dbSession,
		tc:        tc,
		scp:       scp,
		cfg:       cfg,
	}
}

// Handle godoc
// @Summary Create a MachineValidationExternalConfig
// @Description Create a MachineValidationExternalConfig
// @Tags MachineValidationTest
// @Accept json
// @Produce json
// @Security ApiKeyAuth
// @Param org path string true "Name of NGC organization"
// @Param message body model.APIMachineValidationExternalConfigCreateRequest true "MachineValidationExternalConfig creation request"
// @Success 201 {object} model.APIMachineValidationExternalConfig
// @Router /v2/org/{org}/nico/site/{site}/machine-validation/external-config [post]
func (handler CreateMachineValidationExternalConfigHandler) Handle(c echo.Context) error {
	org, dbUser, ctx, logger, handlerSpan := common.SetupHandler("MachineValidationExternalConfig", "Create", c)
	if handlerSpan != nil {
		defer handlerSpan.End()
	}
	if dbUser == nil {
		return cutil.NewAPIErrorResponse(c, http.StatusInternalServerError, "Failed to retrieve current user", nil)
	}
	siteID := c.Param("siteID")

	// Validate org
	ok, err := auth.ValidateOrgMembership(dbUser, org)
	if !ok {
		if err != nil {
			logger.Error().Err(err).Msg("error validating org membership for User in request")
		} else {
			logger.Warn().Msg("could not validate org membership for user, access denied")
		}
		return cutil.NewAPIErrorResponse(c, http.StatusForbidden, fmt.Sprintf("Failed to validate membership for org: %s", org), nil)
	}

	// Validate role, only Provider Admins are allowed to create MachineValidationTest
	ok = auth.ValidateUserRoles(dbUser, org, nil, auth.ProviderAdminRole)
	if !ok {
		logger.Warn().Msg("user does not have Provider Admin role, access denied")
		return cutil.NewAPIErrorResponse(c, http.StatusForbidden, "User does not have Provider Admin role with org", nil)
	}

	// Validate request
	// Bind request data to API model
	apiRequest := model.APIMachineValidationExternalConfigCreateRequest{}
	err = c.Bind(&apiRequest)
	if err != nil {
		logger.Warn().Err(err).Msg("error binding request data into API model")
		return cutil.NewAPIErrorResponse(c, http.StatusBadRequest, "Failed to parse request data, potentially invalid structure", nil)
	}
	// Validate request attributes
	verr := apiRequest.Validate()
	if verr != nil {
		logger.Warn().Err(verr).Msg("error validating MachineValidationExternalConfig creation request data")
		return cutil.NewAPIErrorResponse(c, http.StatusBadRequest, "Error validating Machine Validation External Config creation request data", verr)
	}

	// Check that infrastructureProvider exists in org
	ip, err := common.GetInfrastructureProviderForOrg(ctx, nil, handler.dbSession, org)
	if err != nil {
		logger.Warn().Err(err).Msg("error getting infrastructure provider for org")
		return cutil.NewAPIErrorResponse(c, http.StatusBadRequest, "Failed to retrieve Infrastructure Provider for org", nil)
	}

	// Validate the site for which this test is being created
	site, err := common.GetSiteFromIDString(ctx, nil, siteID, handler.dbSession)
	if err != nil {
		logger.Warn().Err(err).Str("Site ID", siteID).Msg("error getting site from request")
		return cutil.NewAPIErrorResponse(c, http.StatusBadRequest, "Error retrieving Site in request", nil)
	}
	// verify site's infrastructure provider matches org's infrastructure provider
	if site.InfrastructureProviderID != ip.ID {
		return cutil.NewAPIErrorResponse(c, http.StatusBadRequest, "Site specified in request doesn't belong to current org's Provider", nil)
	}

	// Get the temporal client for the site we are working with
	temporalClient, err := handler.scp.GetClientByID(site.ID)
	if err != nil {
		logger.Error().Err(err).Msg("failed to retrieve Temporal client for Site")
		return cutil.NewAPIErrorResponse(c, http.StatusInternalServerError, "Failed to retrieve client for Site", nil)
	}

	// create workflow
	createWorkflowOptions := tclient.StartWorkflowOptions{
		ID:                       "machine-validation-ext-cfg-create-" + apiRequest.Name,
		WorkflowExecutionTimeout: cutil.WorkflowExecutionTimeout,
		TaskQueue:                queue.SiteTaskQueue,
	}
	// build protobuf create request
	createProtoRequest := apiRequest.ToProto()

	logger.Info().Msg("triggering MachineValidationExternalConfig create workflow")

	createCtx, cancel := context.WithTimeout(ctx, cutil.WorkflowContextTimeout)
	defer cancel()

	// Trigger Site workflow
	createWorkflowRun, err := temporalClient.ExecuteWorkflow(createCtx, createWorkflowOptions, "AddUpdateMachineValidationExternalConfig", createProtoRequest)
	if err != nil {
		logger.Error().Err(err).Msg("failed to synchronously start Temporal workflow to create MachineValidationExternalConfig")
		return cutil.NewAPIErrorResponse(c, http.StatusInternalServerError, fmt.Sprintf("Failed to start sync workflow to create Machine Validation External Config on Site: %s", err), nil)
	}
	createWorkflowID := createWorkflowRun.GetID()
	logger.Info().Str("Workflow ID", createWorkflowID).Msg("executed synchronous create MachineValidationExternalConfig workflow")

	// Execute create workflow synchronously
	err = createWorkflowRun.Get(createCtx, nil)
	if err != nil {
		var timeoutErr *tp.TimeoutError
		if errors.As(err, &timeoutErr) || errors.Is(err, context.DeadlineExceeded) || createCtx.Err() != nil {
			return common.TerminateWorkflowOnTimeOut(c, logger, temporalClient, createWorkflowID, err, "MachineValidationExternalConfig", "AddUpdateMachineValidationExternalConfig")
		}
		logger.Error().Err(err).Msg("failed to synchronously execute Temporal workflow to create MachineValidationExternalConfig")
		return cutil.NewAPIErrorResponse(c, http.StatusInternalServerError, fmt.Sprintf("Failed to execute sync workflow to create Machine Validation External Config on Site: %s", err), nil)
	}

	logger.Info().Str("Workflow ID", createWorkflowID).Msg("completed synchronous create MachineValidationExternalConfig workflow")

	// get newly created test
	createdExtCfg, apiErr := getMachineValidationExtCfg(ctx, logger, temporalClient, apiRequest.Name)
	if apiErr != nil {
		return apiErr.Send(c)
	}

	// Create response
	apiObject := model.NewAPIMachineValidationExternalConfig(createdExtCfg)
	logger.Info().Msg("finishing API handler")
	return c.JSON(http.StatusCreated, apiObject)
}

// UpdateMachineValidationExternalConfigHandler is the API Handler for update existing MachineValidationExternalConfig
type UpdateMachineValidationExternalConfigHandler struct {
	dbSession *cdb.Session
	tc        tclient.Client
	scp       *sc.ClientPool
	cfg       *config.Config
}

// NewUpdateMachineValidationExternalConfigHandler initializes and returns a new handler for updating MachineValidationExternalConfig
func NewUpdateMachineValidationExternalConfigHandler(dbSession *cdb.Session, tc tclient.Client, scp *sc.ClientPool, cfg *config.Config) UpdateMachineValidationExternalConfigHandler {
	return UpdateMachineValidationExternalConfigHandler{
		dbSession: dbSession,
		tc:        tc,
		scp:       scp,
		cfg:       cfg,
	}
}

// Handle godoc
// @Summary Update a MachineValidationExternalConfig
// @Description Update a MachineValidationExternalConfig
// @Tags MachineValidationTest
// @Accept json
// @Produce json
// @Security ApiKeyAuth
// @Param org path string true "Name of NGC organization"
// @Param message body model.APIMachineValidationExternalConfigUpdateRequest true "MachineValidationExternalConfig update request"
// @Success 200 {object} model.APIMachineValidationExternalConfig
// @Router /v2/org/{org}/nico/site/{site}/machine-validation/external-config/{name} [patch]
func (handler UpdateMachineValidationExternalConfigHandler) Handle(c echo.Context) error {
	org, dbUser, ctx, logger, handlerSpan := common.SetupHandler("MachineValidationExternalConfig", "Update", c)
	if handlerSpan != nil {
		defer handlerSpan.End()
	}
	if dbUser == nil {
		return cutil.NewAPIErrorResponse(c, http.StatusInternalServerError, "Failed to retrieve current user", nil)
	}
	siteID := c.Param("siteID")

	// Validate org
	ok, err := auth.ValidateOrgMembership(dbUser, org)
	if !ok {
		if err != nil {
			logger.Error().Err(err).Msg("error validating org membership for User in request")
		} else {
			logger.Warn().Msg("could not validate org membership for user, access denied")
		}
		return cutil.NewAPIErrorResponse(c, http.StatusForbidden, fmt.Sprintf("Failed to validate membership for org: %s", org), nil)
	}

	// Validate role, only Provider Admins are allowed to update MachineValidationTest
	ok = auth.ValidateUserRoles(dbUser, org, nil, auth.ProviderAdminRole)
	if !ok {
		logger.Warn().Msg("user does not have Provider Admin role, access denied")
		return cutil.NewAPIErrorResponse(c, http.StatusForbidden, "User does not have Provider Admin role with org", nil)
	}

	// get name
	extCfgName := c.Param("cfgName")
	cotel.SetAttribute(handlerSpan, attribute.String("external_config_name", extCfgName))

	// Bind request data to API model
	apiRequest := model.APIMachineValidationExternalConfigUpdateRequest{}
	err = c.Bind(&apiRequest)
	if err != nil {
		logger.Warn().Err(err).Msg("error binding request data into API model")
		return cutil.NewAPIErrorResponse(c, http.StatusBadRequest, "Failed to parse request data, potentially invalid structure", nil)
	}

	// Check that infrastructureProvider exists in org
	ip, err := common.GetInfrastructureProviderForOrg(ctx, nil, handler.dbSession, org)
	if err != nil {
		logger.Warn().Err(err).Msg("error getting infrastructure provider for org")
		return cutil.NewAPIErrorResponse(c, http.StatusBadRequest, "Failed to retrieve Infrastructure Provider for org", nil)
	}

	// Validate the site for which this test is being updated
	site, err := common.GetSiteFromIDString(ctx, nil, siteID, handler.dbSession)
	if err != nil {
		logger.Warn().Err(err).Str("Site ID", siteID).Msg("error getting site from request")
		return cutil.NewAPIErrorResponse(c, http.StatusBadRequest, "Error retrieving Site in request", nil)
	}
	// verify site's infrastructure provider matches org's infrastructure provider
	if site.InfrastructureProviderID != ip.ID {
		return cutil.NewAPIErrorResponse(c, http.StatusBadRequest, "Site specified in request doesn't belong to current org's Provider", nil)
	}

	// Get the temporal client for the site we are working with
	temporalClient, err := handler.scp.GetClientByID(site.ID)
	if err != nil {
		logger.Error().Err(err).Msg("failed to retrieve Temporal client for Site")
		return cutil.NewAPIErrorResponse(c, http.StatusInternalServerError, "Failed to retrieve client for Site", nil)
	}

	// get existing external config
	currentExtCfgProto, apiErr := getMachineValidationExtCfg(ctx, logger, temporalClient, extCfgName)
	if apiErr != nil {
		return apiErr.Send(c)
	}

	// create workflow
	updateWorkflowOptions := tclient.StartWorkflowOptions{
		ID:                       fmt.Sprintf("machine-validation-ext-cfg-update-%s", extCfgName),
		WorkflowExecutionTimeout: cutil.WorkflowExecutionTimeout,
		TaskQueue:                queue.SiteTaskQueue,
	}
	// build protobuf update request
	updateProtoRequest := &corev1.AddUpdateMachineValidationExternalConfigRequest{
		Name:        extCfgName,
		Description: currentExtCfgProto.Description,
		Config:      currentExtCfgProto.Config,
	}
	if apiRequest.Description != nil {
		updateProtoRequest.Description = apiRequest.Description
	}
	if apiRequest.Config != nil {
		updateProtoRequest.Config = apiRequest.Config
	}

	logger.Info().Msg("triggering MachineValidationExternalConfig update workflow")

	updateCtx, cancel := context.WithTimeout(ctx, cutil.WorkflowContextTimeout)
	defer cancel()

	// Trigger Site workflow
	updateWorkflowRun, err := temporalClient.ExecuteWorkflow(updateCtx, updateWorkflowOptions, "AddUpdateMachineValidationExternalConfig", updateProtoRequest)
	if err != nil {
		logger.Error().Err(err).Msg("failed to synchronously start Temporal workflow to update MachineValidationExternalConfig")
		return cutil.NewAPIErrorResponse(c, http.StatusInternalServerError, fmt.Sprintf("Failed to start sync workflow to update Machine Validation External Config on Site: %s", err), nil)
	}
	updateWorkflowID := updateWorkflowRun.GetID()
	logger.Info().Str("Workflow ID", updateWorkflowID).Msg("executed synchronous update MachineValidationExternalConfig workflow")

	// Execute update workflow synchronously
	var updateProtoResponse *corev1.MachineValidationTestAddUpdateResponse
	err = updateWorkflowRun.Get(updateCtx, &updateProtoResponse)
	if err != nil {
		var timeoutErr *tp.TimeoutError
		if errors.As(err, &timeoutErr) || errors.Is(err, context.DeadlineExceeded) || updateCtx.Err() != nil {
			return common.TerminateWorkflowOnTimeOut(c, logger, temporalClient, updateWorkflowID, err, "MachineValidationExternalConfig", "AddUpdateMachineValidationExternalConfig")
		}
		logger.Error().Err(err).Msg("failed to synchronously execute Temporal workflow to update MachineValidationExternalConfig")
		return cutil.NewAPIErrorResponse(c, http.StatusInternalServerError, fmt.Sprintf("Failed to execute sync workflow to update Machine Validation External Config on Site: %s", err), nil)
	}

	logger.Info().Str("Workflow ID", updateWorkflowID).Msg("completed synchronous update MachineValidationExternalConfig workflow")

	// get updated external config
	updatedExtCfgProto, apiErr := getMachineValidationExtCfg(ctx, logger, temporalClient, extCfgName)
	if apiErr != nil {
		return apiErr.Send(c)
	}

	// Create response
	apiObject := model.NewAPIMachineValidationExternalConfig(updatedExtCfgProto)
	logger.Info().Msg("finishing API handler")
	return c.JSON(http.StatusOK, apiObject)
}

func getMachineValidationExtCfg(ctx context.Context, logger zerolog.Logger, temporalClient tclient.Client, cfgName string) (*corev1.MachineValidationExternalConfig, *cutil.APIError) {
	getWorkflowOptions := tclient.StartWorkflowOptions{
		ID:                       fmt.Sprintf("machine-validation-ext-cfg-get-%s", cfgName),
		WorkflowExecutionTimeout: cutil.WorkflowExecutionTimeout,
		TaskQueue:                queue.SiteTaskQueue,
	}

	// build protobuf request
	getProtoRequest := &corev1.GetMachineValidationExternalConfigsRequest{
		Names: []string{cfgName},
	}

	logger.Info().Msg("triggering MachineValidationExternalConfig get workflow")

	// Add context deadlines
	getCtx, cancel := context.WithTimeout(ctx, cutil.WorkflowContextTimeout)
	defer cancel()

	// Trigger Site workflow
	getWorkflowRun, err := temporalClient.ExecuteWorkflow(getCtx, getWorkflowOptions, "GetMachineValidationExternalConfigs", getProtoRequest)
	if err != nil {
		logger.Error().Err(err).Msg("failed to synchronously start Temporal workflow to get MachineValidationExternalConfig")
		return nil, cutil.NewAPIError(http.StatusInternalServerError, fmt.Sprintf("Failed to start sync workflow to get Machine Validation External Config on Site: %s", err), nil)
	}

	getWorkflowID := getWorkflowRun.GetID()
	logger.Info().Str("Workflow ID", getWorkflowID).Msg("executed synchronous get MachineValidationExternalConfig workflow")

	// Execute get workflow synchronously
	var getProtoResponse *corev1.GetMachineValidationExternalConfigsResponse
	err = getWorkflowRun.Get(getCtx, &getProtoResponse)
	if err != nil {
		logger.Error().Err(err).Msg("failed to synchronously execute Temporal workflow to get MachineValidationExternalConfig")
		return nil, cutil.NewAPIError(http.StatusInternalServerError, fmt.Sprintf("Failed to execute sync workflow to get Machine Validation External Config on Site: %s", err), nil)
	}

	logger.Info().Str("Workflow ID", getWorkflowID).Msg("completed synchronous get MachineValidationExternalConfig workflow")

	if len(getProtoResponse.Configs) == 0 {
		return nil, cutil.NewAPIError(http.StatusNotFound, "No Machine Validation External Config found", nil)
	}
	if len(getProtoResponse.Configs) > 1 {
		logger.Error().Msgf("expected to get 1 MachineValidationExternalConfig and instead got %d", len(getProtoResponse.Configs))
		return nil, cutil.NewAPIError(http.StatusInternalServerError, fmt.Sprintf("Expected to get 1 Machine Validation External Config from Site and instead got %d", len(getProtoResponse.Configs)), nil)
	}
	return getProtoResponse.Configs[0], nil
}

// DeleteMachineValidationExternalConfigHandler is the API Handler for delete existing MachineValidationExternalConfig
type DeleteMachineValidationExternalConfigHandler struct {
	dbSession *cdb.Session
	tc        tclient.Client
	scp       *sc.ClientPool
	cfg       *config.Config
}

// NewDeleteMachineValidationExternalConfigHandler initializes and returns a new handler for updating MachineValidationExternalConfig
func NewDeleteMachineValidationExternalConfigHandler(dbSession *cdb.Session, tc tclient.Client, scp *sc.ClientPool, cfg *config.Config) DeleteMachineValidationExternalConfigHandler {
	return DeleteMachineValidationExternalConfigHandler{
		dbSession: dbSession,
		tc:        tc,
		scp:       scp,
		cfg:       cfg,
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
	if dbUser == nil {
		return cutil.NewAPIErrorResponse(c, http.StatusInternalServerError, "Failed to retrieve current user", nil)
	}
	siteID := c.Param("siteID")

	// Validate org
	ok, err := auth.ValidateOrgMembership(dbUser, org)
	if !ok {
		if err != nil {
			logger.Error().Err(err).Msg("error validating org membership for User in request")
		} else {
			logger.Warn().Msg("could not validate org membership for user, access denied")
		}
		return cutil.NewAPIErrorResponse(c, http.StatusForbidden, fmt.Sprintf("Failed to validate membership for org: %s", org), nil)
	}

	// Validate role, only Provider Admins are allowed to update MachineValidationTest
	ok = auth.ValidateUserRoles(dbUser, org, nil, auth.ProviderAdminRole)
	if !ok {
		logger.Warn().Msg("user does not have Provider Admin role, access denied")
		return cutil.NewAPIErrorResponse(c, http.StatusForbidden, "User does not have Provider Admin role with org", nil)
	}

	// get name
	extCfgName := c.Param("cfgName")
	cotel.SetAttribute(handlerSpan, attribute.String("external_config_name", extCfgName))

	// Check that infrastructureProvider exists in org
	ip, err := common.GetInfrastructureProviderForOrg(ctx, nil, handler.dbSession, org)
	if err != nil {
		logger.Warn().Err(err).Msg("error getting infrastructure provider for org")
		return cutil.NewAPIErrorResponse(c, http.StatusBadRequest, "Failed to retrieve Infrastructure Provider for org", nil)
	}

	// Validate the site for which this test is being updated
	site, err := common.GetSiteFromIDString(ctx, nil, siteID, handler.dbSession)
	if err != nil {
		logger.Warn().Err(err).Str("Site ID", siteID).Msg("error getting site from request")
		return cutil.NewAPIErrorResponse(c, http.StatusBadRequest, "Error retrieving Site in request", nil)
	}
	// verify site's infrastructure provider matches org's infrastructure provider
	if site.InfrastructureProviderID != ip.ID {
		return cutil.NewAPIErrorResponse(c, http.StatusBadRequest, "Site specified in request doesn't belong to current org's Provider", nil)
	}

	// Get the temporal client for the site we are working with
	temporalClient, err := handler.scp.GetClientByID(site.ID)
	if err != nil {
		logger.Error().Err(err).Msg("failed to retrieve Temporal client for Site")
		return cutil.NewAPIErrorResponse(c, http.StatusInternalServerError, "Failed to retrieve client for Site", nil)
	}

	// create workflow
	deleteWorkflowOptions := tclient.StartWorkflowOptions{
		ID:                       fmt.Sprintf("machine-validation-ext-cfg-delete-%s", extCfgName),
		WorkflowExecutionTimeout: cutil.WorkflowExecutionTimeout,
		TaskQueue:                queue.SiteTaskQueue,
	}
	deleteProtoRequest := &corev1.RemoveMachineValidationExternalConfigRequest{
		Name: extCfgName,
	}

	logger.Info().Msg("triggering MachineValidationExternalConfig delete workflow")

	deleteCtx, cancel := context.WithTimeout(ctx, cutil.WorkflowContextTimeout)
	defer cancel()

	// Trigger Site workflow
	deleteWorkflowRun, err := temporalClient.ExecuteWorkflow(deleteCtx, deleteWorkflowOptions, "RemoveMachineValidationExternalConfig", deleteProtoRequest)
	if err != nil {
		logger.Error().Err(err).Msg("failed to synchronously start Temporal workflow to delete MachineValidationExternalConfig")
		return cutil.NewAPIErrorResponse(c, http.StatusInternalServerError, fmt.Sprintf("Failed to start sync workflow to delete Machine Validation External Config on Site: %s", err), nil)
	}
	deleteWorkflowID := deleteWorkflowRun.GetID()
	logger.Info().Str("Workflow ID", deleteWorkflowID).Msg("executed synchronous delete MachineValidationExternalConfig workflow")

	// Wait for the removal workflow to finish.
	err = deleteWorkflowRun.Get(deleteCtx, nil)
	if err != nil {
		var timeoutErr *tp.TimeoutError
		if errors.As(err, &timeoutErr) || errors.Is(err, context.DeadlineExceeded) || deleteCtx.Err() != nil {
			return common.TerminateWorkflowOnTimeOut(c, logger, temporalClient, deleteWorkflowID, err, "MachineValidationExternalConfig", "RemoveMachineValidationExternalConfig")
		}
		logger.Error().Err(err).Msg("failed to synchronously execute Temporal workflow to delete MachineValidationExternalConfig")
		// Only `NotFound` changes the response; other workflow failures stay 500.
		code, _ := common.UnwrapWorkflowError(err)
		if code == http.StatusNotFound {
			return cutil.NewAPIErrorResponse(c, http.StatusNotFound, "No Machine Validation External Config found", nil)
		}
		return cutil.NewAPIErrorResponse(c, http.StatusInternalServerError, fmt.Sprintf("Failed to execute sync workflow to delete Machine Validation External Config on Site: %s", err), nil)
	}

	logger.Info().Str("Workflow ID", deleteWorkflowID).Msg("completed synchronous delete MachineValidationExternalConfig workflow")

	// Create response
	logger.Info().Msg("finishing API handler")
	return c.JSON(http.StatusAccepted, model.NewAPIDeletionAcceptedResponse())
}
