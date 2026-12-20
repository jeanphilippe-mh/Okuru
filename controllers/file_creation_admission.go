package controllers

import (
	"net/http"
	"strconv"
	"time"

	"github.com/jeanphilippe-mh/Okuru/utils"
	"github.com/labstack/echo/v5"
)

func admitFileCreation(c *echo.Context) *echo.HTTPError {
	delay, err := utils.FileCreationDelay(c.Request())
	return fileCreationAdmissionResult(c, delay, err)
}

func admitPreparedFileCreation(c *echo.Context, id, bearer string) *echo.HTTPError {
	delay, err := utils.PreparedFileCreationDelay(c.Request(), id, bearer)
	return fileCreationAdmissionResult(c, delay, err)
}

func fileCreationAdmissionResult(c *echo.Context, delay time.Duration, err error) *echo.HTTPError {
	if err != nil {
		return echo.NewHTTPError(http.StatusServiceUnavailable, "File creation is unavailable")
	}
	if delay > 0 {
		setCreationRetryAfter(c, delay)
		return echo.NewHTTPError(http.StatusTooManyRequests, "File creation limit reached")
	}
	return nil
}

func setCreationRetryAfter(c *echo.Context, delay time.Duration) {
	seconds := (delay + time.Second - 1) / time.Second
	c.Response().Header().Set(echo.HeaderRetryAfter, strconv.FormatInt(int64(seconds), 10))
}
