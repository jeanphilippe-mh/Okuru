package controllers

import (
	"net/http"

	"github.com/jeanphilippe-mh/Okuru/utils"
	"github.com/labstack/echo/v5"
)

// Web and API text-secret creation share one Redis-backed budget. The global
// bound replenishes gradually without waiting for a daily reset.
func admitSecretCreation(c *echo.Context) *echo.HTTPError {
	delay, err := utils.SecretCreationDelay(c.Request())
	if err != nil {
		return echo.NewHTTPError(http.StatusServiceUnavailable, "Secret creation is temporarily unavailable")
	}
	if delay > 0 {
		setCreationRetryAfter(c, delay)
		return echo.NewHTTPError(http.StatusTooManyRequests, "Too many secret creation requests")
	}
	return nil
}
