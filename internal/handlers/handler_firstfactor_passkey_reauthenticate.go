// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package handlers

import (
	"bytes"
	"errors"
	"fmt"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/authelia/authelia/v4/internal/authentication"
	"github.com/authelia/authelia/v4/internal/middlewares"
	"github.com/authelia/authelia/v4/internal/model"
	"github.com/authelia/authelia/v4/internal/regulation"
	"github.com/authelia/authelia/v4/internal/session"
	iwebauthn "github.com/authelia/authelia/v4/internal/webauthn"
)

const (
	logFmtErrPasskeyReauthenticateChallengeGenerate = "Error occurred generating a passkey re-authentication challenge for user '%s': %s"
	logFmtErrPasskeyReauthenticateChallengeValidate = "Error occurred validating a passkey re-authentication challenge for user '%s': %s"
)

// FirstFactorReauthenticatePasskeyGET starts a passkey assertion ceremony which re-authenticates the signed-in user. It
// is the passkey counterpart of FirstFactorReauthenticatePOST: only the signed-in user's own credentials are allowed,
// and user verification is required so the assertion proves the person, not only the device.
func FirstFactorReauthenticatePasskeyGET(ctx *middlewares.AutheliaCtx) {
	var (
		w           *webauthn.WebAuthn
		user        *model.WebAuthnUser
		userSession session.UserSession
		err         error
	)

	if userSession, err = ctx.GetSession(); err != nil {
		ctx.Logger.WithError(err).Errorf(logFmtErrPasskeyReauthenticateChallengeGenerate, "", errStrUserSessionData)

		respondUnauthorized(ctx, messageAuthenticationFailed)

		return
	}

	if userSession.IsAnonymous() {
		ctx.Logger.WithError(errUserAnonymous).Errorf(logFmtErrPasskeyReauthenticateChallengeGenerate, "", errStrUserSessionData)

		respondUnauthorized(ctx, messageAuthenticationFailed)

		return
	}

	if w, err = ctx.GetWebAuthnProvider(); err != nil {
		ctx.Logger.WithError(err).Errorf(logFmtErrPasskeyReauthenticateChallengeGenerate, userSession.Username, "error occurred provisioning the configuration")

		respondUnauthorized(ctx, messageAuthenticationFailed)

		return
	}

	if user, err = loadPasskeyReauthenticateUser(ctx, w.Config.RPID, userSession.Username); err != nil {
		ctx.Logger.WithError(err).Errorf(logFmtErrPasskeyReauthenticateChallengeGenerate, userSession.Username, "error occurred retrieving the WebAuthn user configuration from the storage backend")

		respondUnauthorized(ctx, messageAuthenticationFailed)

		return
	}

	opts := []webauthn.LoginOption{
		webauthn.WithAllowedCredentials(user.WebAuthnCredentialDescriptors()),
		webauthn.WithUserVerification(protocol.VerificationRequired),
		webauthn.WithLoginRelyingPartyID(w.Config.RPID),
	}

	var (
		assertion *protocol.CredentialAssertion
		data      session.WebAuthn
	)

	if assertion, data.SessionData, err = w.BeginLogin(user, opts...); err != nil {
		ctx.Logger.WithError(iwebauthn.FormatError(err)).Errorf(logFmtErrPasskeyReauthenticateChallengeGenerate, userSession.Username, "error occurred starting the authentication session")

		respondUnauthorized(ctx, messageAuthenticationFailed)

		return
	}

	userSession.WebAuthn = &data

	if err = ctx.SaveSession(userSession); err != nil {
		ctx.Logger.WithError(err).Errorf(logFmtErrPasskeyReauthenticateChallengeGenerate, userSession.Username, errStrUserSessionDataSave)

		respondUnauthorized(ctx, messageAuthenticationFailed)

		return
	}

	if err = ctx.SetJSONBody(assertion); err != nil {
		ctx.Logger.WithError(err).Errorf(logFmtErrPasskeyReauthenticateChallengeGenerate, userSession.Username, errStrRespBody)

		respondUnauthorized(ctx, messageAuthenticationFailed)

		return
	}
}

// FirstFactorReauthenticatePasskeyPOST completes the ceremony started by FirstFactorReauthenticatePasskeyGET. On a
// valid, user-verified assertion over the session's own challenge, by one of the signed-in user's own credentials, it
// updates exactly what FirstFactorReauthenticatePOST updates for a correct password: the first factor time (so an
// OpenID Connect max_age or prompt=login is satisfied) and the profile details. The session's authentication method
// references and level are left as they are.
//
//nolint:gocyclo
func FirstFactorReauthenticatePasskeyPOST(ctx *middlewares.AutheliaCtx) {
	var (
		provider    *session.Session
		userSession session.UserSession
		bodyJSON    bodyFirstFactorReauthenticatePasskeyRequest
		response    *protocol.ParsedCredentialAssertionData

		w    *webauthn.WebAuthn
		user *model.WebAuthnUser
		c    *webauthn.Credential

		err error
	)

	if provider, err = ctx.GetSessionProvider(); err != nil {
		ctx.Logger.WithError(err).Errorf(logFmtErrPasskeyReauthenticateChallengeValidate, "", errStrUserSessionData)

		respondUnauthorized(ctx, messageAuthenticationFailed)

		return
	}

	if userSession, err = provider.GetSession(ctx.RequestCtx); err != nil {
		ctx.Logger.WithError(err).Errorf(logFmtErrPasskeyReauthenticateChallengeValidate, "", errStrUserSessionData)

		respondUnauthorized(ctx, messageAuthenticationFailed)

		return
	}

	if userSession.IsAnonymous() {
		ctx.Logger.WithError(errUserAnonymous).Errorf(logFmtErrPasskeyReauthenticateChallengeValidate, "", errStrUserSessionData)

		respondUnauthorized(ctx, messageAuthenticationFailed)

		return
	}

	// The challenge is single use: whatever happens below, it is gone from the session afterwards.
	challenge := userSession.WebAuthn
	saved := false

	defer func() {
		if saved {
			return
		}

		userSession.WebAuthn = nil

		if err := ctx.SaveSession(userSession); err != nil {
			ctx.Logger.WithError(err).Errorf(logFmtErrPasskeyReauthenticateChallengeValidate, userSession.Username, errStrUserSessionDataSave)
		}
	}()

	if challenge == nil || challenge.SessionData == nil {
		ctx.Logger.WithError(fmt.Errorf("challenge session data is not present")).Errorf(logFmtErrPasskeyReauthenticateChallengeValidate, userSession.Username, errStrUserSessionData)

		respondUnauthorized(ctx, messageAuthenticationFailed)

		return
	}

	if err = ctx.ParseBody(&bodyJSON); err != nil {
		ctx.Logger.WithError(err).Errorf(logFmtErrPasskeyReauthenticateChallengeValidate, userSession.Username, errStrReqBodyParse)

		respondUnauthorized(ctx, messageAuthenticationFailed)

		return
	}

	if response, err = protocol.ParseCredentialRequestResponseBody(bytes.NewReader(bodyJSON.Response)); err != nil {
		ctx.Logger.WithError(iwebauthn.FormatError(err)).Errorf(logFmtErrPasskeyReauthenticateChallengeValidate, userSession.Username, errStrReqBodyParse)

		respondUnauthorized(ctx, messageAuthenticationFailed)

		return
	}

	if ban, value, expires, err := ctx.Providers.Regulator.BanCheck(ctx, userSession.Username); err != nil {
		if errors.Is(err, regulation.ErrUserIsBanned) {
			doMarkAuthenticationAttempt(ctx, false, regulation.NewBan(ban, value, expires), regulation.AuthTypePasskey, nil)
		} else {
			ctx.Logger.WithError(err).Errorf(logFmtErrRegulationFail, regulation.AuthTypePasskey, userSession.Username)
		}

		respondUnauthorized(ctx, messageAuthenticationFailed)

		return
	}

	if w, err = ctx.GetWebAuthnProvider(); err != nil {
		ctx.Logger.WithError(err).Errorf(logFmtErrPasskeyReauthenticateChallengeValidate, userSession.Username, "error occurred provisioning the configuration")

		respondUnauthorized(ctx, messageAuthenticationFailed)

		return
	}

	if user, err = loadPasskeyReauthenticateUser(ctx, w.Config.RPID, userSession.Username); err != nil {
		ctx.Logger.WithError(err).Errorf(logFmtErrPasskeyReauthenticateChallengeValidate, userSession.Username, "error occurred retrieving the WebAuthn user configuration from the storage backend")

		respondUnauthorized(ctx, messageAuthenticationFailed)

		return
	}

	// Failures are recorded as AuthTypePasskey, which deliberately does not count toward the 1FA ban (the regulator
	// counts only auth_type '1FA'), the same as /api/firstfactor/passkey: a signed assertion cannot be brute-forced.
	fail := func(err error) {
		doMarkAuthenticationAttempt(ctx, false, regulation.NewBan(regulation.BanTypeNone, userSession.Username, nil), regulation.AuthTypePasskey, err)

		respondUnauthorized(ctx, messageAuthenticationFailed)
	}

	// The user is the signed-in user, loaded from the session and never from the assertion: ValidateLogin checks the
	// session challenge belongs to this user, the credential is one of this user's own, a user handle (if sent) is
	// this user's, the challenge, origin and RP ID match, and the signature verifies.
	if c, err = w.ValidateLogin(user, *challenge.SessionData, response); err != nil {
		fail(iwebauthn.FormatError(err))

		return
	}

	// Required in the challenge and checked by ValidateLogin; checked here again so a re-authentication can never be
	// satisfied by presence alone, whatever the session data says.
	if !response.Response.AuthenticatorData.Flags.HasUserVerified() {
		fail(fmt.Errorf("the authenticator did not verify the user"))

		return
	}

	var found bool

	for _, credential := range user.Credentials {
		if credential.Username != userSession.Username || !bytes.Equal(credential.KID.Bytes(), c.ID) {
			continue
		}

		credential.UpdateSignInInfo(w.Config, ctx.GetClock().Now().UTC(), c)

		if err = ctx.Providers.StorageProvider.UpdateWebAuthnCredentialSignIn(ctx, credential); err != nil {
			ctx.Logger.WithError(err).Errorf(logFmtErrPasskeyReauthenticateChallengeValidate, userSession.Username, "error occurred saving the credential sign-in information to the storage backend")

			respondUnauthorized(ctx, messageAuthenticationFailed)

			return
		}

		found = true

		break
	}

	if !found {
		fail(fmt.Errorf("credential was not found"))

		return
	}

	if c.Authenticator.CloneWarning {
		fail(fmt.Errorf("authenticator sign count indicates that it is cloned"))

		return
	}

	doMarkAuthenticationAttempt(ctx, true, regulation.NewBan(regulation.BanTypeNone, userSession.Username, nil), regulation.AuthTypePasskey, nil)

	if err = ctx.RegenerateSession(); err != nil {
		ctx.Logger.WithError(err).Errorf(logFmtErrSessionRegenerate, regulation.AuthTypePasskey, userSession.Username)

		respondUnauthorized(ctx, messageAuthenticationFailed)

		return
	}

	var details *authentication.UserDetails

	if details, err = ctx.Providers.UserProvider.GetDetails(userSession.Username); err != nil {
		ctx.Logger.WithError(err).Errorf(logFmtErrObtainProfileDetails, regulation.AuthTypePasskey, userSession.Username)

		respondUnauthorized(ctx, messageAuthenticationFailed)

		return
	}

	ctx.Logger.Tracef(logFmtTraceProfileDetails, userSession.Username, details.Groups, details.Emails)

	userSession.SetOneFactorReauthenticate(ctx.GetClock().Now(), details)

	if ctx.Configuration.AuthenticationBackend.RefreshInterval.Update() {
		userSession.RefreshTTL = ctx.GetClock().Now().Add(ctx.Configuration.AuthenticationBackend.RefreshInterval.Value())
	}

	userSession.WebAuthn = nil
	saved = true

	if err = ctx.SaveSession(userSession); err != nil {
		ctx.Logger.WithError(err).Errorf(logFmtErrSessionSave, "updated profile", regulation.AuthTypePasskey, logFmtActionAuthentication, userSession.Username)

		respondUnauthorized(ctx, messageAuthenticationFailed)

		return
	}

	if len(bodyJSON.Flow) > 0 {
		handleFlowResponse(ctx, &userSession, bodyJSON.FlowID, bodyJSON.Flow, bodyJSON.SubFlow, bodyJSON.UserCode)
	} else {
		Handle1FAResponse(ctx, bodyJSON.TargetURL, bodyJSON.RequestMethod, userSession.Username, userSession.Groups)
	}
}

// loadPasskeyReauthenticateUser loads the signed-in user's WebAuthn user and credentials. Unlike the registration
// path it never creates a WebAuthn user: a user with no credential has nothing to re-authenticate with.
func loadPasskeyReauthenticateUser(ctx *middlewares.AutheliaCtx, rpid, username string) (user *model.WebAuthnUser, err error) {
	if user, err = ctx.Providers.StorageProvider.LoadWebAuthnUser(ctx, rpid, username); err != nil {
		return nil, err
	}

	if user == nil {
		return nil, fmt.Errorf("the user has no WebAuthn user")
	}

	if user.Credentials, err = ctx.Providers.StorageProvider.LoadWebAuthnCredentialsByUsername(ctx, rpid, username); err != nil {
		return nil, err
	}

	if len(user.Credentials) == 0 {
		return nil, fmt.Errorf("the user has no WebAuthn credentials")
	}

	if user.DisplayName == "" {
		user.DisplayName = user.Username
	}

	return user, nil
}
