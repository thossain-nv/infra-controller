// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

package model

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/NVIDIA/infra-controller/rest-api/api/pkg/api/model/util"
	cutil "github.com/NVIDIA/infra-controller/rest-api/common/pkg/util"
	corev1 "github.com/NVIDIA/infra-controller/rest-api/proto/core/gen/v1"
	validation "github.com/go-ozzo/ozzo-validation/v4"
	validationis "github.com/go-ozzo/ozzo-validation/v4/is"
)

const (
	// MachineValidationPluginTypeContainer is the OCI container plugin implementation type.
	MachineValidationPluginTypeContainer = "container"
	// MachineValidationPluginMaxTimeoutSeconds bounds plugin execution timeout to 24 hours.
	MachineValidationPluginMaxTimeoutSeconds int64 = 24 * 60 * 60
	// MachineValidationDefaultContext is used when a plugin revision omits contexts.
	MachineValidationDefaultContext = "OnDemand"
)

// APIMachineValidationExecutionState represents the lifecycle state of a validation run item or attempt.
type APIMachineValidationExecutionState string

const (
	MachineValidationExecutionPending APIMachineValidationExecutionState = "Pending"
	MachineValidationExecutionRunning APIMachineValidationExecutionState = "Running"
	MachineValidationExecutionSuccess APIMachineValidationExecutionState = "Success"
	MachineValidationExecutionSkipped APIMachineValidationExecutionState = "Skipped"
	MachineValidationExecutionFailed  APIMachineValidationExecutionState = "Failed"
)

func nonNilStringSlice(values []string) []string {
	if len(values) == 0 {
		return []string{}
	}
	return append([]string(nil), values...)
}

// APIMachineValidationPlugin represents an immutable OCI plugin definition on a test revision or run item.
type APIMachineValidationPlugin struct {
	Type                   string   `json:"type"`
	ContainerPluginAdapter *string  `json:"containerPluginAdapter"`
	Image                  string   `json:"image"`
	Entrypoint             []string `json:"entrypoint"`
	ParametersJSON         string   `json:"parametersJson"`
	Privileged             bool     `json:"privileged"`
	HostAccessFull         bool     `json:"hostAccessFull"`
}

// NewAPIMachineValidationPlugin converts a Core MachineValidationPlugin message to the REST model.
func NewAPIMachineValidationPlugin(proto *corev1.MachineValidationPlugin) *APIMachineValidationPlugin {
	if proto == nil {
		return nil
	}
	pluginType := proto.GetType()
	if pluginType == "" {
		pluginType = MachineValidationPluginTypeContainer
	}
	var adapter *string
	if proto.ContainerPluginAdapter != nil {
		adapter = cutil.GetPtr(proto.GetContainerPluginAdapter())
	}
	return &APIMachineValidationPlugin{
		Type:                   pluginType,
		ContainerPluginAdapter: adapter,
		Image:                  proto.GetImage(),
		Entrypoint:             nonNilStringSlice(proto.GetEntrypoint()),
		ParametersJSON:         proto.GetParametersJson(),
		Privileged:             proto.GetPrivileged(),
		HostAccessFull:         proto.GetHostAccessFull(),
	}
}

// APIMachineValidationPluginCreateRequest describes the OCI plugin configuration for a new plugin revision.
type APIMachineValidationPluginCreateRequest struct {
	Type                   *string  `json:"type"`
	ContainerPluginAdapter *string  `json:"containerPluginAdapter"`
	Image                  string   `json:"image"`
	Entrypoint             []string `json:"entrypoint"`
	ParametersJSON         *string  `json:"parametersJson"`
	Privileged             *bool    `json:"privileged"`
	HostAccessFull         *bool    `json:"hostAccessFull"`
}

func validatePluginImage(value interface{}) error {
	image, ok := value.(string)
	if !ok {
		return errors.New("must be a string")
	}
	if image == "" {
		return nil
	}
	namePart, digestPart, hasDigest := strings.Cut(image, "@")
	if !hasDigest {
		return errors.New("must include a SHA256 digest (e.g. registry.example.com/plugin:tag@sha256:<digest>)")
	}
	if namePart == "" {
		return errors.New("image name before '@' must not be empty")
	}
	if strings.Contains(digestPart, "@") {
		return errors.New("must contain a single '@sha256:<digest>' suffix")
	}
	hexDigest, hasPrefix := strings.CutPrefix(digestPart, "sha256:")
	if !hasPrefix {
		return errors.New("digest must use the 'sha256:' algorithm prefix")
	}
	decoded, err := hex.DecodeString(hexDigest)
	if err != nil {
		return errors.New("digest must be valid hexadecimal")
	}
	if len(decoded) != 32 {
		return errors.New("SHA256 digest must decode to 32 bytes")
	}
	registry, _, hasSlash := strings.Cut(namePart, "/")
	if !hasSlash || (!strings.Contains(registry, ".") && !strings.Contains(registry, ":") && registry != "localhost") {
		return errors.New("must include an explicit registry hostname")
	}
	return nil
}

func validatePluginParametersJSON(value interface{}) error {
	rawPtr, ok := value.(*string)
	if !ok || rawPtr == nil || *rawPtr == "" {
		return nil
	}
	var parsed map[string]interface{}
	err := json.Unmarshal([]byte(*rawPtr), &parsed)
	if err != nil || parsed == nil {
		return errors.New("must be a valid JSON object")
	}
	return nil
}

func validateNonBlankOptionalString(value interface{}) error {
	strPtr, ok := value.(*string)
	if !ok || strPtr == nil {
		return nil
	}
	if strings.TrimSpace(*strPtr) == "" {
		return errors.New("must not be empty")
	}
	return nil
}

func (p APIMachineValidationPluginCreateRequest) validateHostAccessFull(_ interface{}) error {
	if p.HostAccessFull != nil && *p.HostAccessFull && (p.Privileged == nil || !*p.Privileged) {
		return errors.New("full host access requires privileged plugin execution")
	}
	return nil
}

// Validate checks the OCI plugin fields before converting to the Core protobuf.
func (p APIMachineValidationPluginCreateRequest) Validate() error {
	return validation.ValidateStruct(&p,
		validation.Field(&p.Type,
			validation.When(p.Type != nil && *p.Type != "",
				validation.In(MachineValidationPluginTypeContainer).Error("must be container"))),
		validation.Field(&p.ContainerPluginAdapter,
			validation.By(validateNonBlankOptionalString)),
		validation.Field(&p.Image,
			validation.Required.Error(validationErrorValueRequired),
			validation.By(validatePluginImage)),
		validation.Field(&p.Entrypoint,
			validation.Required.Error(validationErrorValueRequired),
			validation.Each(validation.Required.Error(validationErrorValueRequired))),
		validation.Field(&p.ParametersJSON,
			validation.By(validatePluginParametersJSON)),
		validation.Field(&p.HostAccessFull,
			validation.By(p.validateHostAccessFull)),
	)
}

// ToProto converts the validated plugin request into a Core MachineValidationPlugin message.
func (p APIMachineValidationPluginCreateRequest) ToProto() *corev1.MachineValidationPlugin {
	pluginType := MachineValidationPluginTypeContainer
	if p.Type != nil && *p.Type != "" {
		pluginType = *p.Type
	}
	parametersJSON := "{}"
	if p.ParametersJSON != nil && *p.ParametersJSON != "" {
		parametersJSON = *p.ParametersJSON
	}
	privileged := false
	if p.Privileged != nil {
		privileged = *p.Privileged
	}
	hostAccessFull := false
	if p.HostAccessFull != nil {
		hostAccessFull = *p.HostAccessFull
	}
	var adapter *string
	if p.ContainerPluginAdapter != nil {
		adapter = cutil.GetPtr(*p.ContainerPluginAdapter)
	}
	return &corev1.MachineValidationPlugin{
		Type:                   pluginType,
		ContainerPluginAdapter: adapter,
		Image:                  p.Image,
		Entrypoint:             append([]string(nil), p.Entrypoint...),
		ParametersJson:         parametersJSON,
		Privileged:             privileged,
		HostAccessFull:         hostAccessFull,
	}
}

// APIMachineValidationTest captures a Machine Validation test or immutable OCI plugin revision.
type APIMachineValidationTest struct {
	TestID             string                      `json:"testID"`
	Name               string                      `json:"name"`
	Description        string                      `json:"description"`
	Contexts           []string                    `json:"contexts"`
	ContainerImgName   string                      `json:"containerImgName"`
	IsExecuteInHost    bool                        `json:"isExecuteInHost"`
	ContainerArgs      string                      `json:"containerArgs"`
	Command            string                      `json:"command"`
	Args               string                      `json:"args"`
	ExtraErrFile       string                      `json:"extraErrFile"`
	ExternalConfigFile string                      `json:"externalConfigFile"`
	PreCondition       string                      `json:"preCondition"`
	Timeout            int64                       `json:"timeout"`
	ExtraOutputFile    string                      `json:"extraOutputFile"`
	Version            string                      `json:"version"`
	SupportedPlatforms []string                    `json:"supportedPlatforms"`
	ModifiedBy         string                      `json:"modifiedBy"`
	IsVerified         bool                        `json:"isVerified"`
	IsReadOnly         bool                        `json:"isReadOnly"`
	CustomTags         []string                    `json:"customTags"`
	Components         []string                    `json:"components"`
	LastModifiedAt     string                      `json:"lastModifiedAt"`
	IsEnabled          bool                        `json:"isEnabled"`
	Plugin             *APIMachineValidationPlugin `json:"plugin"`
	FullHostApproved   bool                        `json:"fullHostApproved"`
}

// NewAPIMachineValidationTest converts a Core MachineValidationTest message to the REST model.
func NewAPIMachineValidationTest(proto *corev1.MachineValidationTest) *APIMachineValidationTest {
	if proto == nil {
		return nil
	}
	return &APIMachineValidationTest{
		TestID:             proto.GetTestId(),
		Name:               proto.GetName(),
		Description:        proto.GetDescription(),
		Contexts:           nonNilStringSlice(proto.GetContexts()),
		ContainerImgName:   proto.GetImgName(),
		IsExecuteInHost:    proto.GetExecuteInHost(),
		ContainerArgs:      proto.GetContainerArg(),
		Command:            proto.GetCommand(),
		Args:               proto.GetArgs(),
		ExtraErrFile:       proto.GetExtraErrFile(),
		ExternalConfigFile: proto.GetExternalConfigFile(),
		PreCondition:       proto.GetPreCondition(),
		Timeout:            proto.GetTimeout(),
		ExtraOutputFile:    proto.GetExtraOutputFile(),
		Version:            proto.GetVersion(),
		SupportedPlatforms: nonNilStringSlice(proto.GetSupportedPlatforms()),
		ModifiedBy:         proto.GetModifiedBy(),
		IsVerified:         proto.GetVerified(),
		IsReadOnly:         proto.GetReadOnly(),
		CustomTags:         nonNilStringSlice(proto.GetCustomTags()),
		Components:         nonNilStringSlice(proto.GetComponents()),
		LastModifiedAt:     proto.GetLastModifiedAt(),
		IsEnabled:          proto.GetIsEnabled(),
		Plugin:             NewAPIMachineValidationPlugin(proto.GetPlugin()),
		FullHostApproved:   proto.GetFullHostApproved(),
	}
}

func parseConfigVersionNumber(version string) (uint64, bool) {
	trimmed, ok := strings.CutPrefix(version, "V")
	if !ok {
		return 0, false
	}
	numberPart, _, hasDash := strings.Cut(trimmed, "-")
	if !hasDash || numberPart == "" {
		return 0, false
	}
	num, err := strconv.ParseUint(numberPart, 10, 64)
	if err != nil {
		return 0, false
	}
	return num, true
}

// CompareMachineValidationVersion orders Core ConfigVersion strings numerically by revision number,
// falling back to lexicographical comparison for ties or non-standard version strings.
func CompareMachineValidationVersion(a string, b string) int {
	numA, okA := parseConfigVersionNumber(a)
	numB, okB := parseConfigVersionNumber(b)
	if okA && okB && numA != numB {
		if numA < numB {
			return -1
		}
		return 1
	}
	return strings.Compare(a, b)
}

// APIMachineValidationTestsGetAllRequest captures query filters for listing Machine Validation tests on a Site.
type APIMachineValidationTestsGetAllRequest struct {
	SiteID             string   `query:"siteId"`
	TestID             *string  `query:"testId"`
	SupportedPlatforms []string `query:"supportedPlatforms"`
	Contexts           []string `query:"contexts"`
	IsReadOnly         *bool    `query:"isReadOnly"`
	CustomTags         []string `query:"customTags"`
	IsEnabled          *bool    `query:"isEnabled"`
	IsVerified         *bool    `query:"isVerified"`
}

// Validate checks the query parameters for listing Machine Validation tests.
func (r APIMachineValidationTestsGetAllRequest) Validate() error {
	return validation.ValidateStruct(&r,
		validation.Field(&r.SiteID,
			validation.Required.Error(validationErrorValueRequired),
			validationis.UUID.Error(validationErrorInvalidUUID)),
		validation.Field(&r.TestID,
			validation.By(validateNonBlankOptionalString)),
		validation.Field(&r.SupportedPlatforms,
			validation.Each(validation.Required.Error(validationErrorValueRequired))),
		validation.Field(&r.Contexts,
			validation.Each(validation.Required.Error(validationErrorValueRequired))),
		validation.Field(&r.CustomTags,
			validation.Each(validation.Required.Error(validationErrorValueRequired))),
	)
}

// ToProto converts the validated filter into a Core MachineValidationTestsGetRequest.
func (r APIMachineValidationTestsGetAllRequest) ToProto() *corev1.MachineValidationTestsGetRequest {
	return &corev1.MachineValidationTestsGetRequest{
		TestId:             r.TestID,
		SupportedPlatforms: r.SupportedPlatforms,
		Contexts:           r.Contexts,
		ReadOnly:           r.IsReadOnly,
		CustomTags:         r.CustomTags,
		IsEnabled:          r.IsEnabled,
		Verified:           r.IsVerified,
	}
}

// APIMachineValidationTestVersionsGetAllRequest captures path and query parameters for listing revisions of a test.
type APIMachineValidationTestVersionsGetAllRequest struct {
	TestID     string `json:"-"`
	SiteID     string `query:"siteId"`
	IsReadOnly *bool  `query:"isReadOnly"`
	IsEnabled  *bool  `query:"isEnabled"`
	IsVerified *bool  `query:"isVerified"`
}

// Validate checks path and query parameters for listing test revisions.
func (r APIMachineValidationTestVersionsGetAllRequest) Validate() error {
	return validation.ValidateStruct(&r,
		validation.Field(&r.TestID,
			validation.Required.Error(validationErrorValueRequired)),
		validation.Field(&r.SiteID,
			validation.Required.Error(validationErrorValueRequired),
			validationis.UUID.Error(validationErrorInvalidUUID)),
	)
}

// ToProto converts the validated revision filter into a Core MachineValidationTestsGetRequest.
func (r APIMachineValidationTestVersionsGetAllRequest) ToProto() *corev1.MachineValidationTestsGetRequest {
	testID := r.TestID
	return &corev1.MachineValidationTestsGetRequest{
		TestId:    &testID,
		ReadOnly:  r.IsReadOnly,
		IsEnabled: r.IsEnabled,
		Verified:  r.IsVerified,
	}
}

// APIMachineValidationTestGetRequest captures path and query parameters for retrieving one test revision.
type APIMachineValidationTestGetRequest struct {
	TestID  string `json:"-"`
	Version string `json:"-"`
	SiteID  string `query:"siteId"`
}

// Validate checks path and query parameters for retrieving a test revision.
func (r APIMachineValidationTestGetRequest) Validate() error {
	return validation.ValidateStruct(&r,
		validation.Field(&r.TestID,
			validation.Required.Error(validationErrorValueRequired)),
		validation.Field(&r.Version,
			validation.Required.Error(validationErrorValueRequired)),
		validation.Field(&r.SiteID,
			validation.Required.Error(validationErrorValueRequired),
			validationis.UUID.Error(validationErrorInvalidUUID)),
	)
}

// ToProto converts the validated lookup into a Core MachineValidationTestsGetRequest.
func (r APIMachineValidationTestGetRequest) ToProto() *corev1.MachineValidationTestsGetRequest {
	testID := r.TestID
	version := r.Version
	return &corev1.MachineValidationTestsGetRequest{
		TestId:  &testID,
		Version: &version,
	}
}

// APIMachineValidationTestCreateRequest creates an immutable OCI plugin revision on a Site.
type APIMachineValidationTestCreateRequest struct {
	SiteID             string                                   `json:"siteId"`
	Name               string                                   `json:"name"`
	Description        *string                                  `json:"description"`
	Contexts           []string                                 `json:"contexts"`
	SupportedPlatforms []string                                 `json:"supportedPlatforms"`
	CustomTags         []string                                 `json:"customTags"`
	Components         []string                                 `json:"components"`
	Timeout            *int64                                   `json:"timeout"`
	IsReadOnly         *bool                                    `json:"isReadOnly"`
	Plugin             *APIMachineValidationPluginCreateRequest `json:"plugin"`
}

// Validate checks the plugin revision creation request before calling Core.
func (r APIMachineValidationTestCreateRequest) Validate() error {
	return validation.ValidateStruct(&r,
		validation.Field(&r.SiteID,
			validation.Required.Error(validationErrorValueRequired),
			validationis.UUID.Error(validationErrorInvalidUUID)),
		validation.Field(&r.Name,
			validation.Required.Error(validationErrorStringLength64),
			validation.By(util.ValidateNameCharacters),
			validation.Length(2, 64).Error(validationErrorStringLength64)),
		validation.Field(&r.Description,
			validation.When(r.Description != nil,
				validation.Length(0, 1024).Error(validationErrorDescriptionStringLength))),
		validation.Field(&r.Contexts,
			validation.Each(validation.Required.Error(validationErrorValueRequired))),
		validation.Field(&r.SupportedPlatforms,
			validation.Each(validation.Required.Error(validationErrorValueRequired))),
		validation.Field(&r.CustomTags,
			validation.Each(validation.Required.Error(validationErrorValueRequired))),
		validation.Field(&r.Components,
			validation.Each(validation.Required.Error(validationErrorValueRequired))),
		validation.Field(&r.Timeout,
			validation.When(r.Timeout != nil,
				validation.Required.Error("must be between 1 and 86400 seconds"),
				validation.Min(int64(1)).Error("must be between 1 and 86400 seconds"),
				validation.Max(MachineValidationPluginMaxTimeoutSeconds).Error("must be between 1 and 86400 seconds"))),
		validation.Field(&r.Plugin,
			validation.NotNil.Error(validationErrorValueRequired)),
	)
}

// ToProto converts the validated creation request into a Core MachineValidationTestAddRequest.
func (r APIMachineValidationTestCreateRequest) ToProto() *corev1.MachineValidationTestAddRequest {
	contexts := append([]string(nil), r.Contexts...)
	if len(contexts) == 0 {
		contexts = []string{MachineValidationDefaultContext}
	}
	var plugin *corev1.MachineValidationPlugin
	if r.Plugin != nil {
		plugin = r.Plugin.ToProto()
	}
	return &corev1.MachineValidationTestAddRequest{
		Name:               r.Name,
		Description:        r.Description,
		Contexts:           contexts,
		Timeout:            r.Timeout,
		SupportedPlatforms: append([]string(nil), r.SupportedPlatforms...),
		ReadOnly:           r.IsReadOnly,
		CustomTags:         append([]string(nil), r.CustomTags...),
		Components:         append([]string(nil), r.Components...),
		Plugin:             plugin,
	}
}

// APIMachineValidationTestUpdateRequest enables or disables one Machine Validation test revision.
type APIMachineValidationTestUpdateRequest struct {
	TestID    string `json:"-"`
	Version   string `json:"-"`
	SiteID    string `json:"siteId"`
	IsEnabled *bool  `json:"isEnabled"`
}

// Validate checks the enable/disable request before calling Core.
func (r APIMachineValidationTestUpdateRequest) Validate() error {
	return validation.ValidateStruct(&r,
		validation.Field(&r.TestID,
			validation.Required.Error(validationErrorValueRequired)),
		validation.Field(&r.Version,
			validation.Required.Error(validationErrorValueRequired)),
		validation.Field(&r.SiteID,
			validation.Required.Error(validationErrorValueRequired),
			validationis.UUID.Error(validationErrorInvalidUUID)),
		validation.Field(&r.IsEnabled,
			validation.NotNil.Error(validationErrorValueRequired)),
	)
}

// ToProto converts the validated enable/disable request into a Core MachineValidationTestEnableDisableTestRequest.
func (r APIMachineValidationTestUpdateRequest) ToProto() *corev1.MachineValidationTestEnableDisableTestRequest {
	isEnabled := false
	if r.IsEnabled != nil {
		isEnabled = *r.IsEnabled
	}
	return &corev1.MachineValidationTestEnableDisableTestRequest{
		TestId:    r.TestID,
		Version:   r.Version,
		IsEnabled: isEnabled,
	}
}

// APIMachineValidationTestActionRequest captures the Site scope and path identity for verification or full-host approval.
type APIMachineValidationTestActionRequest struct {
	TestID  string `json:"-"`
	Version string `json:"-"`
	SiteID  string `json:"siteId"`
}

// Validate checks the action request before calling Core.
func (r APIMachineValidationTestActionRequest) Validate() error {
	return validation.ValidateStruct(&r,
		validation.Field(&r.TestID,
			validation.Required.Error(validationErrorValueRequired)),
		validation.Field(&r.Version,
			validation.Required.Error(validationErrorValueRequired)),
		validation.Field(&r.SiteID,
			validation.Required.Error(validationErrorValueRequired),
			validationis.UUID.Error(validationErrorInvalidUUID)),
	)
}

// ToVerifyProto builds a Core MachineValidationTestVerfiedRequest.
func (r APIMachineValidationTestActionRequest) ToVerifyProto() *corev1.MachineValidationTestVerfiedRequest {
	return &corev1.MachineValidationTestVerfiedRequest{
		TestId:  r.TestID,
		Version: r.Version,
	}
}

// ToApproveFullHostProto builds a Core MachineValidationTestFullHostApprovalRequest.
func (r APIMachineValidationTestActionRequest) ToApproveFullHostProto() *corev1.MachineValidationTestFullHostApprovalRequest {
	return &corev1.MachineValidationTestFullHostApprovalRequest{
		TestId:  r.TestID,
		Version: r.Version,
	}
}

// APILegacyMachineValidationTestCreateRequest retains the deprecated site-scoped creation payload.
type APILegacyMachineValidationTestCreateRequest struct {
	Name               string   `json:"name"`
	Command            string   `json:"command"`
	Args               string   `json:"args"`
	Description        *string  `json:"description"`
	Contexts           []string `json:"contexts"`
	ContainerImgName   *string  `json:"containerImgName"`
	IsExecuteInHost    *bool    `json:"isExecuteInHost"`
	ContainerArgs      *string  `json:"containerArgs"`
	ExtraErrFile       *string  `json:"extraErrFile"`
	ExternalConfigFile *string  `json:"externalConfigFile"`
	PreCondition       *string  `json:"preCondition"`
	Timeout            *int64   `json:"timeout"`
	ExtraOutputFile    *string  `json:"extraOutputFile"`
	SupportedPlatforms []string `json:"supportedPlatforms"`
	IsReadOnly         *bool    `json:"isReadOnly"`
	CustomTags         []string `json:"customTags"`
	Components         []string `json:"components"`
	IsEnabled          *bool    `json:"isEnabled"`
}

// Validate checks the deprecated site-scoped creation request.
func (req APILegacyMachineValidationTestCreateRequest) Validate() error {
	err := validation.ValidateStruct(&req,
		validation.Field(&req.Name,
			validation.Required.Error(validationErrorStringLength64),
			validation.By(util.ValidateNameCharacters),
			validation.Length(2, 64).Error(validationErrorStringLength64)),
		validation.Field(&req.Command,
			validation.Required.Error(validationErrorStringLength),
			validation.By(util.ValidateNameCharacters),
			validation.Length(2, 256).Error(validationErrorStringLength)),
		validation.Field(&req.Args,
			validation.Required.Error(validationErrorValueRequired),
			validation.By(util.ValidateNameCharacters)),
	)
	if err != nil {
		return err
	}
	return nil
}

// ToProto converts the deprecated creation request to a Core MachineValidationTestAddRequest.
func (req APILegacyMachineValidationTestCreateRequest) ToProto() *corev1.MachineValidationTestAddRequest {
	return &corev1.MachineValidationTestAddRequest{
		Name:               req.Name,
		Command:            req.Command,
		Args:               req.Args,
		Description:        req.Description,
		Contexts:           req.Contexts,
		ImgName:            req.ContainerImgName,
		ExecuteInHost:      req.IsExecuteInHost,
		ContainerArg:       req.ContainerArgs,
		ExtraErrFile:       req.ExtraErrFile,
		ExternalConfigFile: req.ExternalConfigFile,
		PreCondition:       req.PreCondition,
		Timeout:            req.Timeout,
		ExtraOutputFile:    req.ExtraOutputFile,
		SupportedPlatforms: req.SupportedPlatforms,
		ReadOnly:           req.IsReadOnly,
		CustomTags:         req.CustomTags,
		Components:         req.Components,
		IsEnabled:          req.IsEnabled,
	}
}

// APILegacyMachineValidationTestUpdateRequest retains the deprecated site-scoped update payload.
type APILegacyMachineValidationTestUpdateRequest struct {
	Name               *string  `json:"name"`
	Command            *string  `json:"command"`
	Args               *string  `json:"args"`
	Description        *string  `json:"description"`
	Contexts           []string `json:"contexts"`
	ContainerImgName   *string  `json:"containerImgName"`
	IsExecuteInHost    *bool    `json:"isExecuteInHost"`
	ContainerArgs      *string  `json:"containerArgs"`
	ExtraErrFile       *string  `json:"extraErrFile"`
	ExternalConfigFile *string  `json:"externalConfigFile"`
	PreCondition       *string  `json:"preCondition"`
	Timeout            *int64   `json:"timeout"`
	ExtraOutputFile    *string  `json:"extraOutputFile"`
	SupportedPlatforms []string `json:"supportedPlatforms"`
	IsVerified         *bool    `json:"isVerified"`
	CustomTags         []string `json:"customTags"`
	Components         []string `json:"components"`
	IsEnabled          *bool    `json:"isEnabled"`
}

// ToProto converts the deprecated update request to a Core MachineValidationTestUpdateRequest.
func (req APILegacyMachineValidationTestUpdateRequest) ToProto(testID string, testVersion string) *corev1.MachineValidationTestUpdateRequest {
	return &corev1.MachineValidationTestUpdateRequest{
		TestId:  testID,
		Version: testVersion,
		Payload: &corev1.MachineValidationTestUpdateRequest_Payload{
			Name:               req.Name,
			Command:            req.Command,
			Args:               req.Args,
			Description:        req.Description,
			Contexts:           req.Contexts,
			ImgName:            req.ContainerImgName,
			ExecuteInHost:      req.IsExecuteInHost,
			ContainerArg:       req.ContainerArgs,
			ExtraErrFile:       req.ExtraErrFile,
			ExternalConfigFile: req.ExternalConfigFile,
			PreCondition:       req.PreCondition,
			Timeout:            req.Timeout,
			ExtraOutputFile:    req.ExtraOutputFile,
			SupportedPlatforms: req.SupportedPlatforms,
			Verified:           req.IsVerified,
			CustomTags:         req.CustomTags,
			Components:         req.Components,
			IsEnabled:          req.IsEnabled,
		},
	}
}

// APILegacyMachineValidationTestsFilter retains the deprecated site-scoped filter.
type APILegacyMachineValidationTestsFilter struct {
	SupportedPlatforms []string `query:"supportedPlatforms"`
	Contexts           []string `query:"contexts"`
	IsReadOnly         *bool    `query:"isReadOnly"`
	CustomTags         []string `query:"customTags"`
	IsEnabled          *bool    `query:"isEnabled"`
	IsVerified         *bool    `query:"isVerified"`
}

// ToProto converts the deprecated filter to a Core MachineValidationTestsGetRequest.
func (filter APILegacyMachineValidationTestsFilter) ToProto() *corev1.MachineValidationTestsGetRequest {
	return &corev1.MachineValidationTestsGetRequest{
		SupportedPlatforms: filter.SupportedPlatforms,
		Contexts:           filter.Contexts,
		ReadOnly:           filter.IsReadOnly,
		CustomTags:         filter.CustomTags,
		IsEnabled:          filter.IsEnabled,
		Verified:           filter.IsVerified,
	}
}

type APIMachineValidationResult struct {
	Name         string    `json:"name"`
	Description  string    `json:"description"`
	Command      string    `json:"command"`
	Args         string    `json:"args"`
	StdOut       string    `json:"stdOut"`
	StdErr       string    `json:"stdErr"`
	Context      string    `json:"context"`
	ExitCode     int       `json:"exitCode"`
	StartTime    time.Time `json:"startTime"`
	EndTime      time.Time `json:"endTime"`
	ValidationID string    `json:"validationID"`
	TestID       string    `json:"testID"`
}

// NewAPIMachineValidationResult converts a Core MachineValidationResult to the REST model.
// When includeOutput is false, StdOut and StdErr are left empty so privileged Tenants do not
// receive unredacted command output.
func NewAPIMachineValidationResult(proto *corev1.MachineValidationResult, includeOutput bool) *APIMachineValidationResult {
	if proto == nil {
		return nil
	}
	apio := &APIMachineValidationResult{
		Name:         proto.GetName(),
		Description:  proto.GetDescription(),
		Command:      proto.GetCommand(),
		Args:         proto.GetArgs(),
		Context:      proto.GetContext(),
		ExitCode:     int(proto.GetExitCode()),
		ValidationID: proto.GetValidationId().GetValue(),
		TestID:       proto.GetTestId(),
	}
	if includeOutput {
		apio.StdOut = proto.GetStdOut()
		apio.StdErr = proto.GetStdErr()
	}
	if proto.GetStartTime() != nil {
		apio.StartTime = proto.GetStartTime().AsTime()
	}
	if proto.GetEndTime() != nil {
		apio.EndTime = proto.GetEndTime().AsTime()
	}
	return apio
}

type APIMachineValidationRun struct {
	ValidationID           string                     `json:"validationID"`
	MachineID              string                     `json:"machineID"`
	StartTime              time.Time                  `json:"startTime"`
	EndTime                *time.Time                 `json:"endTime"`
	LastHeartbeatAt        *time.Time                 `json:"lastHeartbeatAt"`
	Name                   string                     `json:"name"`
	Context                string                     `json:"context"`
	Status                 APIMachineValidationStatus `json:"status"`
	DurationToCompleteSecs int64                      `json:"durationToCompleteSecs"`
}

type APIMachineValidationState string

const (
	MachineValidationStarted    APIMachineValidationState = "Started"
	MachineValidationInProgress APIMachineValidationState = "InProgress"
	MachineValidationSuccess    APIMachineValidationState = "Success"
	MachineValidationFailed     APIMachineValidationState = "Failed"
	MachineValidationSkipped    APIMachineValidationState = "Skipped"
)

type APIMachineValidationStatus struct {
	State     APIMachineValidationState `json:"state"`
	Total     uint32                    `json:"total"`
	Completed uint32                    `json:"completed"`
}

func NewAPIMachineValidationRun(proto *corev1.MachineValidationRun) *APIMachineValidationRun {
	if proto == nil {
		return nil
	}
	apio := &APIMachineValidationRun{
		ValidationID: proto.GetValidationId().GetValue(),
		MachineID:    proto.GetMachineId().GetId(),
		Name:         proto.GetName(),
		Context:      proto.GetContext(),
	}
	if protoStart := proto.GetStartTime(); protoStart != nil {
		apio.StartTime = protoStart.AsTime()
	}
	if protoEnd := proto.GetEndTime(); protoEnd != nil {
		endTime := protoEnd.AsTime()
		apio.EndTime = &endTime
	}
	if protoHeartbeat := proto.GetLastHeartbeatAt(); protoHeartbeat != nil {
		heartbeatTime := protoHeartbeat.AsTime()
		apio.LastHeartbeatAt = &heartbeatTime
	}
	if protoStatus := proto.GetStatus(); protoStatus != nil {
		apio.Status = APIMachineValidationStatus{
			Total:     protoStatus.GetTotal(),
			Completed: protoStatus.GetCompletedTests(),
		}
		if sts, ok := protoStatus.GetMachineValidationState().(*corev1.MachineValidationStatus_Started); ok {
			if sts.Started == corev1.MachineValidationStarted_Started {
				apio.Status.State = MachineValidationStarted
			}
		} else if sts, ok := protoStatus.GetMachineValidationState().(*corev1.MachineValidationStatus_InProgress); ok {
			if sts.InProgress == corev1.MachineValidationInProgress_InProgress {
				apio.Status.State = MachineValidationInProgress
			}
		} else if sts, ok := protoStatus.GetMachineValidationState().(*corev1.MachineValidationStatus_Completed); ok {
			switch sts.Completed {
			case corev1.MachineValidationCompleted_Success:
				apio.Status.State = MachineValidationSuccess
			case corev1.MachineValidationCompleted_Failed:
				apio.Status.State = MachineValidationFailed
			case corev1.MachineValidationCompleted_Skipped:
				apio.Status.State = MachineValidationSkipped
			}
		}
	}
	if protoDuration := proto.GetDurationToComplete(); protoDuration != nil {
		apio.DurationToCompleteSecs = protoDuration.GetSeconds()
	}
	return apio
}

// APIMachineValidationRunItem represents one planned test execution item within a Machine Validation run.
type APIMachineValidationRunItem struct {
	RunItemID              string                             `json:"runItemId"`
	ValidationID           string                             `json:"validationId"`
	TestID                 string                             `json:"testId"`
	TestVersion            *string                            `json:"testVersion"`
	DisplayName            string                             `json:"displayName"`
	Context                string                             `json:"context"`
	Component              *string                            `json:"component"`
	State                  APIMachineValidationExecutionState `json:"state"`
	OrderIndex             uint32                             `json:"orderIndex"`
	Attempt                uint32                             `json:"attempt"`
	MaxAttempts            uint32                             `json:"maxAttempts"`
	TimeoutSecs            *int64                             `json:"timeoutSecs"`
	StartedAt              *time.Time                         `json:"startedAt"`
	EndedAt                *time.Time                         `json:"endedAt"`
	LastHeartbeatAt        *time.Time                         `json:"lastHeartbeatAt"`
	SkipReason             *string                            `json:"skipReason"`
	FailureReason          *string                            `json:"failureReason"`
	CurrentAttemptID       *string                            `json:"currentAttemptId"`
	Plugin                 *APIMachineValidationPlugin        `json:"plugin"`
	PluginFullHostApproved bool                               `json:"pluginFullHostApproved"`
}

// NewAPIMachineValidationRunItem converts a Core MachineValidationRunItem message to the REST model.
func NewAPIMachineValidationRunItem(proto *corev1.MachineValidationRunItem) *APIMachineValidationRunItem {
	if proto == nil {
		return nil
	}
	apio := &APIMachineValidationRunItem{
		RunItemID:              proto.GetRunItemId().GetValue(),
		ValidationID:           proto.GetValidationId().GetValue(),
		TestID:                 proto.GetTestId(),
		DisplayName:            proto.GetDisplayName(),
		Context:                proto.GetContext(),
		State:                  APIMachineValidationExecutionState(proto.GetState()),
		OrderIndex:             proto.GetOrderIndex(),
		Attempt:                proto.GetAttempt(),
		MaxAttempts:            proto.GetMaxAttempts(),
		Plugin:                 NewAPIMachineValidationPlugin(proto.GetPlugin()),
		PluginFullHostApproved: proto.GetPluginFullHostApproved(),
	}
	if proto.TestVersion != nil {
		apio.TestVersion = cutil.GetPtr(proto.GetTestVersion())
	}
	if proto.Component != nil {
		apio.Component = cutil.GetPtr(proto.GetComponent())
	}
	if protoTimeout := proto.GetTimeout(); protoTimeout != nil {
		apio.TimeoutSecs = cutil.GetPtr(protoTimeout.GetSeconds())
	}
	if protoStarted := proto.GetStartedAt(); protoStarted != nil {
		startedAt := protoStarted.AsTime()
		apio.StartedAt = &startedAt
	}
	if protoEnded := proto.GetEndedAt(); protoEnded != nil {
		endedAt := protoEnded.AsTime()
		apio.EndedAt = &endedAt
	}
	if protoHeartbeat := proto.GetLastHeartbeatAt(); protoHeartbeat != nil {
		heartbeatAt := protoHeartbeat.AsTime()
		apio.LastHeartbeatAt = &heartbeatAt
	}
	if proto.SkipReason != nil {
		apio.SkipReason = cutil.GetPtr(proto.GetSkipReason())
	}
	if proto.FailureReason != nil {
		apio.FailureReason = cutil.GetPtr(proto.GetFailureReason())
	}
	if currentAttempt := proto.GetCurrentAttemptId(); currentAttempt != nil && currentAttempt.GetValue() != "" {
		apio.CurrentAttemptID = cutil.GetPtr(currentAttempt.GetValue())
	}
	return apio
}

// APIMachineValidationAttempt represents one execution attempt for a Machine Validation run item.
type APIMachineValidationAttempt struct {
	AttemptID             string                             `json:"attemptId"`
	RunItemID             string                             `json:"runItemId"`
	AttemptNumber         uint32                             `json:"attemptNumber"`
	State                 APIMachineValidationExecutionState `json:"state"`
	Command               *string                            `json:"command"`
	Args                  *string                            `json:"args"`
	ContainerImage        *string                            `json:"containerImage"`
	ExecuteInHost         *bool                              `json:"executeInHost"`
	ExitCode              *int32                             `json:"exitCode"`
	FailureClassification *string                            `json:"failureClassification"`
	StartedAt             *time.Time                         `json:"startedAt"`
	EndedAt               *time.Time                         `json:"endedAt"`
	LastHeartbeatAt       *time.Time                         `json:"lastHeartbeatAt"`
	StdoutSummary         *string                            `json:"stdoutSummary"`
	StderrSummary         *string                            `json:"stderrSummary"`
}

// NewAPIMachineValidationAttempt converts a Core MachineValidationAttempt message to the REST model.
func NewAPIMachineValidationAttempt(proto *corev1.MachineValidationAttempt) *APIMachineValidationAttempt {
	if proto == nil {
		return nil
	}
	apio := &APIMachineValidationAttempt{
		AttemptID:     proto.GetAttemptId().GetValue(),
		RunItemID:     proto.GetRunItemId().GetValue(),
		AttemptNumber: proto.GetAttemptNumber(),
		State:         APIMachineValidationExecutionState(proto.GetState()),
	}
	if proto.Command != nil {
		apio.Command = cutil.GetPtr(proto.GetCommand())
	}
	if proto.Args != nil {
		apio.Args = cutil.GetPtr(proto.GetArgs())
	}
	if proto.ContainerImage != nil {
		apio.ContainerImage = cutil.GetPtr(proto.GetContainerImage())
	}
	if proto.ExecuteInHost != nil {
		apio.ExecuteInHost = cutil.GetPtr(proto.GetExecuteInHost())
	}
	if proto.ExitCode != nil {
		apio.ExitCode = cutil.GetPtr(proto.GetExitCode())
	}
	if proto.FailureClassification != nil {
		apio.FailureClassification = cutil.GetPtr(proto.GetFailureClassification())
	}
	if protoStarted := proto.GetStartedAt(); protoStarted != nil {
		startedAt := protoStarted.AsTime()
		apio.StartedAt = &startedAt
	}
	if protoEnded := proto.GetEndedAt(); protoEnded != nil {
		endedAt := protoEnded.AsTime()
		apio.EndedAt = &endedAt
	}
	if protoHeartbeat := proto.GetLastHeartbeatAt(); protoHeartbeat != nil {
		heartbeatAt := protoHeartbeat.AsTime()
		apio.LastHeartbeatAt = &heartbeatAt
	}
	if proto.StdoutSummary != nil {
		apio.StdoutSummary = cutil.GetPtr(proto.GetStdoutSummary())
	}
	if proto.StderrSummary != nil {
		apio.StderrSummary = cutil.GetPtr(proto.GetStderrSummary())
	}
	return apio
}

// APIMachineValidationRunCreateRequest contains optional filters for an
// on-demand Machine validation run.
type APIMachineValidationRunCreateRequest struct {
	Tags               []string `json:"tags,omitempty"`
	AllowedTests       []string `json:"allowedTests,omitempty"`
	RunUnverifiedTests bool     `json:"runUnverifiedTests,omitempty"`
	Contexts           []string `json:"contexts,omitempty"`
}

// Validate ensures the on-demand Machine validation filters are well-formed.
func (r APIMachineValidationRunCreateRequest) Validate() error {
	return validation.ValidateStruct(&r,
		validation.Field(&r.Tags, validation.Each(validation.Required)),
		validation.Field(&r.AllowedTests, validation.Each(validation.Required)),
		validation.Field(&r.Contexts, validation.Each(validation.Required)),
	)
}

// ToProto converts an on-demand Machine validation request to the Core API model.
func (r APIMachineValidationRunCreateRequest) ToProto(machineID string) *corev1.MachineValidationOnDemandRequest {
	return &corev1.MachineValidationOnDemandRequest{
		MachineId:         &corev1.MachineId{Id: machineID},
		Tags:              r.Tags,
		Action:            corev1.MachineValidationOnDemandRequest_Start,
		AllowedTests:      r.AllowedTests,
		RunUnverfiedTests: r.RunUnverifiedTests,
		Contexts:          r.Contexts,
	}
}

// NewAPIMachineValidationRunFromOnDemandResponse converts the Core response to
// the REST API model. The validation ID fallback supports older Core versions
// that do not populate the run field.
func NewAPIMachineValidationRunFromOnDemandResponse(response *corev1.MachineValidationOnDemandResponse) *APIMachineValidationRun {
	run := response.GetRun()
	if run == nil {
		run = &corev1.MachineValidationRun{ValidationId: response.GetValidationId()}
	}
	return NewAPIMachineValidationRun(run)
}

type APIMachineValidationExternalConfig struct {
	Name        string    `json:"name"`
	Description string    `json:"description"`
	Config      []byte    `json:"config"`
	Version     string    `json:"version"`
	Timestamp   time.Time `json:"timestamp"`
}

func NewAPIMachineValidationExternalConfig(proto *corev1.MachineValidationExternalConfig) *APIMachineValidationExternalConfig {
	apio := &APIMachineValidationExternalConfig{
		Name:        proto.GetName(),
		Description: proto.GetDescription(),
		Config:      proto.GetConfig(),
		Version:     proto.GetVersion(),
	}
	if protoTime := proto.GetTimestamp(); protoTime != nil {
		apio.Timestamp = protoTime.AsTime()
	}
	return apio
}

type APIMachineValidationExternalConfigCreateRequest struct {
	Name        string  `json:"name"`
	Description *string `json:"description"`
	Config      []byte  `json:"config"`
}

// Validate ensures that the values passed in request are acceptable
func (req APIMachineValidationExternalConfigCreateRequest) Validate() error {
	err := validation.ValidateStruct(&req,
		validation.Field(&req.Name,
			validation.Required.Error(validationErrorStringLength64),
			validation.By(util.ValidateNameCharacters),
			validation.Length(2, 64).Error(validationErrorStringLength64)),
		validation.Field(&req.Config,
			validation.Required.Error(validationErrorValueRequired)),
	)
	if err != nil {
		return err
	}
	return nil
}

func (req APIMachineValidationExternalConfigCreateRequest) ToProto() *corev1.AddUpdateMachineValidationExternalConfigRequest {
	return &corev1.AddUpdateMachineValidationExternalConfigRequest{
		Name:        req.Name,
		Description: req.Description,
		Config:      req.Config,
	}
}

type APIMachineValidationExternalConfigUpdateRequest struct {
	Description *string `json:"description"`
	Config      []byte  `json:"config"`
}
