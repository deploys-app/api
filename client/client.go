package client

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/deploys-app/api"
)

const endpoint = "https://api.deploys.app/"

// headerChannel mirrors api.HeaderChannel at package scope because invoke()'s
// `api` path parameter shadows the api package inside the method body.
const headerChannel = api.HeaderChannel

type Error struct {
	Message string `json:"message"`
}

func (err *Error) Error() string {
	return err.Message
}

func (err *Error) apiError() error {
	// try to convert error message to api error
	// TODO: find a best way to handle this, error code ?
	for _, e := range api.AllErrors {
		if e.Error() == err.Message {
			return e
		}
	}
	return err
}

type invoker interface {
	invoke(ctx context.Context, api string, r any, res any) error
}

type Client struct {
	HTTPClient *http.Client
	Endpoint   string
	Auth       func(r *http.Request)

	// Channel declares which client surface this request comes through. When
	// set, it is sent as the api.HeaderChannel header and recorded on audit
	// log entries (e.g. "console", "cli", "mcp"). Leave empty for direct API
	// callers; the server defaults those to api.AuditChannelAPI.
	Channel api.AuditChannel
}

func (c *Client) httpClient() *http.Client {
	if c.HTTPClient == nil {
		return http.DefaultClient
	}
	return c.HTTPClient
}

func (c *Client) endpoint() string {
	if c.Endpoint == "" {
		return endpoint
	}
	return strings.TrimSuffix(c.Endpoint, "/") + "/"
}

func (c *Client) Me() api.Me {
	return meClient{c}
}

func (c *Client) Location() api.Location {
	return locationClient{c}
}

func (c *Client) Project() api.Project {
	return projectClient{c}
}

func (c *Client) Billing() api.Billing {
	return billingClient{c}
}

func (c *Client) ServiceAccount() api.ServiceAccount {
	return serviceAccountClient{c}
}

func (c *Client) Role() api.Role {
	return roleClient{c}
}

func (c *Client) Deployment() api.Deployment {
	return deploymentClient{c}
}

func (c *Client) Errors() api.Errors {
	return errorClient{c}
}

func (c *Client) Domain() api.Domain {
	return domainClient{c}
}

func (c *Client) Route() api.Route {
	return routeClient{c}
}

func (c *Client) WAF() api.WAF {
	return wafClient{c}
}

func (c *Client) WAFList() api.WAFLists {
	return wafListClient{c}
}

func (c *Client) Cache() api.Cache {
	return cacheClient{c}
}

func (c *Client) Transform() api.Transform {
	return transformClient{c}
}

func (c *Client) Disk() api.Disk {
	return diskClient{c}
}

func (c *Client) PullSecret() api.PullSecret {
	return pullSecretClient{c}
}

func (c *Client) WorkloadIdentity() api.WorkloadIdentity {
	return workloadIdentityClient{c}
}

func (c *Client) Email() api.Email {
	return emailClient{c}
}

func (c *Client) Registry() api.Registry {
	return registryClient{c}
}

func (c *Client) EnvGroup() api.EnvGroup {
	return envGroupClient{c}
}

func (c *Client) Collector() api.Collector {
	return collectorClient{c}
}

func (c *Client) Deployer() api.Deployer {
	return deployerClient{c}
}

func (c *Client) Access() api.Access {
	return accessClient{c}
}

func (c *Client) AuditLog() api.AuditLog {
	return auditLogClient{c}
}

func (c *Client) Dropbox() api.Dropbox {
	return dropboxClient{c}
}

func (c *Client) GitHub() api.GitHub {
	return githubClient{c}
}

func (c *Client) Scheduler() api.Scheduler {
	return schedulerClient{c}
}

func (c *Client) Notification() api.Notification {
	return notificationClient{c}
}

func (c *Client) Alert() api.Alert {
	return alertClient{c}
}

func (c *Client) MetricSource() api.MetricSource {
	return metricSourceClient{c}
}

// requestOptions keep nil slices and maps encoding as null in request bodies.
// v2 would send [] / {}, which the server cannot tell apart from an explicit
// empty value: on override fields such as DeploymentDeploy.Env or Command, null
// means the caller did not set it.
var requestOptions = json.JoinOptions(
	json.FormatNilSliceAsNull(true),
	json.FormatNilMapAsNull(true),
)

func (c *Client) invoke(ctx context.Context, api string, r any, res any) error {
	if err := validRequest(r); err != nil {
		return err
	}

	var reqBody bytes.Buffer
	err := json.MarshalWrite(&reqBody, r, requestOptions)
	if err != nil {
		return err
	}

	req, err := http.NewRequest(http.MethodPost, c.endpoint()+api, &reqBody)
	if err != nil {
		return err
	}
	req = req.WithContext(ctx)
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	req.Header.Set("Accept", "application/json")
	if c.Channel != "" {
		req.Header.Set(headerChannel, string(c.Channel))
	}
	if c.Auth != nil {
		c.Auth(req)
	}

	resp, err := c.httpClient().Do(req)
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("api return not ok; statusCode=%d", resp.StatusCode)
	}
	defer io.Copy(io.Discard, resp.Body)

	var errMsg Error
	var respBody struct {
		OK     bool `json:"ok"`
		Result any  `json:"result"`
		Error  any  `json:"error"`
	}
	respBody.Result = res
	respBody.Error = &errMsg

	err = json.UnmarshalRead(resp.Body, &respBody)
	if err != nil {
		return err
	}

	if !respBody.OK {
		return errMsg.apiError()
	}
	return nil
}

func validRequest(r any) error {
	if r == nil {
		return nil
	}

	if r, ok := r.(interface {
		Valid() error
	}); ok {
		return r.Valid()
	}

	return nil
}
