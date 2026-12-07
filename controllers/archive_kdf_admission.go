package controllers

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/jeanphilippe-mh/Okuru/utils"
	"github.com/labstack/echo/v5"
)

func reserveAdmittedArchiveKDF(c *echo.Context, shareID string, resume bool) (context.Context, func(), *echo.HTTPError) {
	return reserveArchiveKDFWithinBudget(c, shareID, resume, utils.ReserveArchiveKDF)
}

func reserveArchiveKDFWithinBudget(c *echo.Context, shareID string, resume bool, reserve func(context.Context) (context.Context, func(), error)) (context.Context, func(), *echo.HTTPError) {
	// A refused request must not take the shared scrypt slot. This read-only
	// check also leaves counters untouched if the slot turns out to be busy.
	if httpErr := archiveKDFRate(c, shareID, resume, true); httpErr != nil {
		return nil, nil, httpErr
	}
	ctx, release, err := reserve(c.Request().Context())
	if errors.Is(err, utils.ErrArchiveKDFBusy) {
		c.Response().Header().Set("Retry-After", "1")
		return nil, nil, echo.NewHTTPError(http.StatusServiceUnavailable, "Archive password processing is busy")
	}
	if err != nil {
		return nil, nil, echo.NewHTTPError(http.StatusServiceUnavailable, "Archive password processing is unavailable")
	}
	// Another request may have spent a budget after the check. The debit
	// enforces the current Redis counts before a view or session attempt.
	if httpErr := admitArchiveKDF(c, shareID, resume); httpErr != nil {
		release()
		return nil, nil, httpErr
	}
	return ctx, release, nil
}

func admitArchiveKDF(c *echo.Context, shareID string, resume bool) *echo.HTTPError {
	return archiveKDFRate(c, shareID, resume, false)
}

// Bound password-derived work per client, per share and across processes.
// Redis keys contain hashed identities, never bearer keys or passwords.
func archiveKDFRate(c *echo.Context, shareID string, resume, checkOnly bool) *echo.HTTPError {
	clientAction, identityAction := utils.AllowClientAction, utils.AllowIdentityAction
	if checkOnly {
		clientAction, identityAction = utils.CheckClientAction, utils.CheckIdentityAction
	}
	action := "file_kdf_upload"
	perOrigin, shareAction, perShare := 6, "file_kdf_share", 4
	if shareID != "" {
		action = "file_kdf_download"
	}
	if resume {
		action, perOrigin = "file_kdf_resume", 8
		shareAction, perShare = "file_kdf_resume_share", 8
	}
	allowed, err := clientAction(c.Request(), action, perOrigin, 24, time.Minute)
	if httpErr := archiveKDFRateResult(c, allowed, err); httpErr != nil {
		return httpErr
	}
	if shareID != "" {
		allowed, err = identityAction(shareID, shareAction, perShare, 24, time.Minute)
		if httpErr := archiveKDFRateResult(c, allowed, err); httpErr != nil {
			return httpErr
		}
	}
	allowed, err = identityAction("global", "file_kdf_all", 24, 24, time.Minute)
	return archiveKDFRateResult(c, allowed, err)
}

func archiveKDFRateResult(c *echo.Context, allowed bool, err error) *echo.HTTPError {
	if err != nil {
		return echo.NewHTTPError(http.StatusServiceUnavailable, "Archive password processing is unavailable")
	}
	if !allowed {
		c.Response().Header().Set("Retry-After", "60")
		return echo.NewHTTPError(http.StatusTooManyRequests, "Archive password processing limit reached")
	}
	return nil
}
