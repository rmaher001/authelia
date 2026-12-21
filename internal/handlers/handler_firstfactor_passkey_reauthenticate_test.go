// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package handlers

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"net/url"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/protocol/webauthncbor"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/valyala/fasthttp"
	"go.uber.org/mock/gomock"

	"github.com/authelia/authelia/v4/internal/authentication"
	"github.com/authelia/authelia/v4/internal/configuration/schema"
	"github.com/authelia/authelia/v4/internal/mocks"
	"github.com/authelia/authelia/v4/internal/model"
	"github.com/authelia/authelia/v4/internal/oidc"
	"github.com/authelia/authelia/v4/internal/session"
)

const (
	tReauthRPID      = "login.example.com"
	tReauthOrigin    = "https://login.example.com:8080"
	tReauthChallenge = "cmVhdXRoZW50aWNhdGUtd2l0aC1hLWZyZXNoLXBhc3NrZXk"

	tReauthFlagUP = 0x01
	tReauthFlagUV = 0x04
)

// tReauthAuthenticator is a software authenticator: a P-256 key bound to one credential ID and one user handle.
type tReauthAuthenticator struct {
	key        *ecdsa.PrivateKey
	kid        []byte
	userHandle []byte
}

func newTReauthAuthenticator(t *testing.T, kid, userHandle string) *tReauthAuthenticator {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	return &tReauthAuthenticator{key: key, kid: []byte(kid), userHandle: []byte(userHandle)}
}

func (a *tReauthAuthenticator) credential(t *testing.T, username string) model.WebAuthnCredential {
	t.Helper()

	raw, err := a.key.PublicKey.Bytes()
	require.NoError(t, err)

	cose := webauthncose.EC2PublicKeyData{
		PublicKeyData: webauthncose.PublicKeyData{
			KeyType:   int64(webauthncose.EllipticKey),
			Algorithm: int64(webauthncose.AlgES256),
		},
		Curve:  int64(webauthncose.P256),
		XCoord: raw[1:33],
		YCoord: raw[33:65],
	}

	pub, err := webauthncbor.Marshal(cose)
	require.NoError(t, err)

	return model.WebAuthnCredential{
		ID:              1,
		CreatedAt:       time.Now(),
		RPID:            tReauthRPID,
		Username:        username,
		Description:     "passkey",
		KID:             model.NewBase64(a.kid),
		AttestationType: "none",
		Attachment:      "platform",
		SignCount:       0,
		Discoverable:    true,
		Present:         true,
		Verified:        true,
		PublicKey:       pub,
	}
}

// assertion builds the JSON request body a browser would send after navigator.credentials.get().
func (a *tReauthAuthenticator) assertion(t *testing.T, challenge string, flags byte) string {
	t.Helper()

	clientData, err := json.Marshal(map[string]any{
		"type":        "webauthn.get",
		"challenge":   challenge,
		"origin":      tReauthOrigin,
		"crossOrigin": false,
	})
	require.NoError(t, err)

	rpHash := sha256.Sum256([]byte(tReauthRPID))

	authData := make([]byte, 0, 37)
	authData = append(authData, rpHash[:]...)
	authData = append(authData, flags)
	authData = binary.BigEndian.AppendUint32(authData, 0)

	clientHash := sha256.Sum256(clientData)
	signed := sha256.Sum256(append(append([]byte{}, authData...), clientHash[:]...))

	sig, err := ecdsa.SignASN1(rand.Reader, a.key, signed[:])
	require.NoError(t, err)

	enc := base64.RawURLEncoding.EncodeToString

	body, err := json.Marshal(map[string]any{
		"response": map[string]any{
			"id":    enc(a.kid),
			"rawId": enc(a.kid),
			"type":  "public-key",
			"response": map[string]any{
				"authenticatorData": enc(authData),
				"clientDataJSON":    enc(clientData),
				"signature":         enc(sig),
				"userHandle":        enc(a.userHandle),
			},
			"clientExtensionResults":  map[string]any{},
			"authenticatorAttachment": "platform",
		},
	})
	require.NoError(t, err)

	return string(body)
}

// tReauthSignedInSession puts the mock into the state of a user who signed in an hour ago and now has an open
// re-authentication challenge, as FirstFactorReauthenticatePasskeyGET leaves it.
func tReauthSignedInSession(t *testing.T, mock *mocks.MockAutheliaCtx, username, userHandle string, signedInAt time.Time) {
	t.Helper()

	us, err := mock.Ctx.GetSession()
	require.NoError(t, err)

	us.SetOneFactorPassword(signedInAt, &authentication.UserDetails{Username: username}, false)
	us.WebAuthn = &session.WebAuthn{
		SessionData: &webauthn.SessionData{
			Challenge:        tReauthChallenge,
			RelyingPartyID:   tReauthRPID,
			UserID:           []byte(userHandle),
			Expires:          time.Now().Add(time.Minute),
			UserVerification: protocol.VerificationRequired,
		},
	}

	require.NoError(t, mock.Ctx.SaveSession(us))
}

func tReauthMock(t *testing.T, body string) *mocks.MockAutheliaCtx {
	t.Helper()

	mock := mocks.NewMockAutheliaCtx(t)

	mock.Ctx.Configuration.WebAuthn = schema.DefaultWebAuthnConfiguration
	mock.Ctx.Configuration.WebAuthn.EnablePasskeyLogin = true
	mock.Ctx.Request.Header.Set(fasthttp.HeaderXForwardedHost, "login.example.com:8080")

	if body != "" {
		mock.Ctx.Request.SetBodyString(body)
	}

	return mock
}

func tReauthExpectNoBans(mock *mocks.MockAutheliaCtx, username string) {
	mock.StorageMock.EXPECT().LoadBannedIP(mock.Ctx, gomock.Any()).Return(nil, nil)
	mock.StorageMock.EXPECT().LoadBannedUser(mock.Ctx, username).Return(nil, nil)
}

func tReauthExpectUser(mock *mocks.MockAutheliaCtx, username, userHandle string, credentials ...model.WebAuthnCredential) {
	mock.StorageMock.EXPECT().
		LoadWebAuthnUser(mock.Ctx, tReauthRPID, username).
		Return(&model.WebAuthnUser{ID: 1, RPID: tReauthRPID, Username: username, UserID: userHandle}, nil)
	mock.StorageMock.EXPECT().
		LoadWebAuthnCredentialsByUsername(mock.Ctx, tReauthRPID, username).
		Return(credentials, nil)
}

func tReauthExpectSuccess(mock *mocks.MockAutheliaCtx, username string) {
	mock.StorageMock.EXPECT().UpdateWebAuthnCredentialSignIn(mock.Ctx, gomock.Any()).Return(nil)
	mock.StorageMock.EXPECT().AppendAuthenticationLog(mock.Ctx, gomock.Any()).Return(nil)
	mock.UserProviderMock.EXPECT().GetDetails(username).Return(&authentication.UserDetails{
		Username:    username,
		DisplayName: "John Smith",
		Emails:      []string{"john@example.com"},
		Groups:      []string{"admins"},
	}, nil)
}

func TestReauthenticateWithWebAuthnSetsAuthTime(t *testing.T) {
	const userHandle = "john-user-handle"

	authenticator := newTReauthAuthenticator(t, "john-passkey", userHandle)

	mock := tReauthMock(t, authenticator.assertion(t, tReauthChallenge, tReauthFlagUP|tReauthFlagUV))
	defer mock.Close()

	signedInAt := time.Now().Add(-time.Hour).Truncate(time.Second).UTC()

	tReauthSignedInSession(t, mock, testUsername, userHandle, signedInAt)

	before, err := mock.Ctx.GetSession()
	require.NoError(t, err)

	tReauthExpectNoBans(mock, testUsername)
	tReauthExpectUser(mock, testUsername, userHandle, authenticator.credential(t, testUsername))
	tReauthExpectSuccess(mock, testUsername)

	start := time.Now().Truncate(time.Second)

	FirstFactorReauthenticatePasskeyPOST(mock.Ctx)

	assert.Equal(t, fasthttp.StatusOK, mock.Ctx.Response.StatusCode(), string(mock.Ctx.Response.Body()))

	us, err := mock.Ctx.GetSession()
	require.NoError(t, err)

	assert.Equal(t, testUsername, us.Username)
	assert.Nil(t, us.WebAuthn, "the challenge must be single use")
	assert.False(t, us.GetFirstFactorAuthn().Before(start), "the first factor time must be the time of the passkey re-authentication")
	assert.Equal(t, us.GetFirstFactorAuthn(), us.LastAuthenticatedTime())

	// Exactly what the password re-authentication path updates, and nothing more: the method references and the
	// second factor are untouched, so a re-ask never changes the session's authentication level.
	assert.Equal(t, before.AuthenticationMethodRefs, us.AuthenticationMethodRefs)
	assert.Equal(t, before.SecondFactorAuthnTimestamp, us.SecondFactorAuthnTimestamp)
	assert.Equal(t, before.AuthenticationLevel(false), us.AuthenticationLevel(false))
	assert.Equal(t, "John Smith", us.DisplayName)
	assert.Equal(t, []string{"admins"}, us.Groups)
	assert.Equal(t, []string{"john@example.com"}, us.Emails)
}

func TestReauthenticateWebAuthnWrongUserRejected(t *testing.T) {
	const (
		johnHandle  = "john-user-handle"
		harryHandle = "harry-user-handle"
		harry       = "harry"
	)

	john := newTReauthAuthenticator(t, "john-passkey", johnHandle)
	harrys := newTReauthAuthenticator(t, "harry-passkey", harryHandle)

	// Harry is signed in; John's passkey answers Harry's re-authentication challenge.
	mock := tReauthMock(t, john.assertion(t, tReauthChallenge, tReauthFlagUP|tReauthFlagUV))
	defer mock.Close()

	signedInAt := time.Now().Add(-time.Hour).Truncate(time.Second).UTC()

	tReauthSignedInSession(t, mock, harry, harryHandle, signedInAt)

	tReauthExpectNoBans(mock, harry)
	tReauthExpectUser(mock, harry, harryHandle, harrys.credential(t, harry))
	mock.StorageMock.EXPECT().AppendAuthenticationLog(mock.Ctx, gomock.Any()).Return(nil)

	FirstFactorReauthenticatePasskeyPOST(mock.Ctx)

	assert.Equal(t, fasthttp.StatusUnauthorized, mock.Ctx.Response.StatusCode())
	assert.JSONEq(t, `{"status":"KO","message":"Authentication failed. Check your credentials."}`, string(mock.Ctx.Response.Body()))

	us, err := mock.Ctx.GetSession()
	require.NoError(t, err)

	assert.Equal(t, harry, us.Username)
	assert.Equal(t, signedInAt, us.GetFirstFactorAuthn(), "a rejected assertion must not refresh the authentication time")
	assert.Nil(t, us.WebAuthn, "a rejected challenge must not be reusable")
}

func TestReauthenticateWebAuthnWithoutUserVerificationRejected(t *testing.T) {
	const userHandle = "john-user-handle"

	authenticator := newTReauthAuthenticator(t, "john-passkey", userHandle)

	mock := tReauthMock(t, authenticator.assertion(t, tReauthChallenge, tReauthFlagUP))
	defer mock.Close()

	signedInAt := time.Now().Add(-time.Hour).Truncate(time.Second).UTC()

	tReauthSignedInSession(t, mock, testUsername, userHandle, signedInAt)

	tReauthExpectNoBans(mock, testUsername)
	tReauthExpectUser(mock, testUsername, userHandle, authenticator.credential(t, testUsername))
	mock.StorageMock.EXPECT().AppendAuthenticationLog(mock.Ctx, gomock.Any()).Return(nil)

	FirstFactorReauthenticatePasskeyPOST(mock.Ctx)

	assert.Equal(t, fasthttp.StatusUnauthorized, mock.Ctx.Response.StatusCode())

	us, err := mock.Ctx.GetSession()
	require.NoError(t, err)

	assert.Equal(t, signedInAt, us.GetFirstFactorAuthn())
}

func TestReauthenticateWebAuthnStaleChallengeRejected(t *testing.T) {
	const userHandle = "john-user-handle"

	authenticator := newTReauthAuthenticator(t, "john-passkey", userHandle)

	// An assertion over some other challenge (a replay) is not accepted for the one in the session.
	mock := tReauthMock(t, authenticator.assertion(t, "b2xkLWNoYWxsZW5nZS1mcm9tLWFub3RoZXItc2Vzc2lvbg", tReauthFlagUP|tReauthFlagUV))
	defer mock.Close()

	signedInAt := time.Now().Add(-time.Hour).Truncate(time.Second).UTC()

	tReauthSignedInSession(t, mock, testUsername, userHandle, signedInAt)

	tReauthExpectNoBans(mock, testUsername)
	tReauthExpectUser(mock, testUsername, userHandle, authenticator.credential(t, testUsername))
	mock.StorageMock.EXPECT().AppendAuthenticationLog(mock.Ctx, gomock.Any()).Return(nil)

	FirstFactorReauthenticatePasskeyPOST(mock.Ctx)

	assert.Equal(t, fasthttp.StatusUnauthorized, mock.Ctx.Response.StatusCode())

	us, err := mock.Ctx.GetSession()
	require.NoError(t, err)

	assert.Equal(t, signedInAt, us.GetFirstFactorAuthn())
}

func TestReauthenticateWebAuthnWithoutChallengeRejected(t *testing.T) {
	const userHandle = "john-user-handle"

	authenticator := newTReauthAuthenticator(t, "john-passkey", userHandle)

	mock := tReauthMock(t, authenticator.assertion(t, tReauthChallenge, tReauthFlagUP|tReauthFlagUV))
	defer mock.Close()

	signedInAt := time.Now().Add(-time.Hour).Truncate(time.Second).UTC()

	tReauthSignedInSession(t, mock, testUsername, userHandle, signedInAt)

	us, err := mock.Ctx.GetSession()
	require.NoError(t, err)

	us.WebAuthn = nil

	require.NoError(t, mock.Ctx.SaveSession(us))

	FirstFactorReauthenticatePasskeyPOST(mock.Ctx)

	assert.Equal(t, fasthttp.StatusUnauthorized, mock.Ctx.Response.StatusCode())

	us, err = mock.Ctx.GetSession()
	require.NoError(t, err)

	assert.Equal(t, signedInAt, us.GetFirstFactorAuthn())
}

func TestReauthenticateWebAuthnAnonymousRejected(t *testing.T) {
	authenticator := newTReauthAuthenticator(t, "john-passkey", "john-user-handle")

	mock := tReauthMock(t, authenticator.assertion(t, tReauthChallenge, tReauthFlagUP|tReauthFlagUV))
	defer mock.Close()

	FirstFactorReauthenticatePasskeyPOST(mock.Ctx)

	assert.Equal(t, fasthttp.StatusUnauthorized, mock.Ctx.Response.StatusCode())

	us, err := mock.Ctx.GetSession()
	require.NoError(t, err)

	assert.True(t, us.IsAnonymous())
}

func TestMaxAgeSatisfiedByFreshPasskey(t *testing.T) {
	const userHandle = "john-user-handle"

	authenticator := newTReauthAuthenticator(t, "john-passkey", userHandle)

	mock := tReauthMock(t, authenticator.assertion(t, tReauthChallenge, tReauthFlagUP|tReauthFlagUV))
	defer mock.Close()

	// vault.lan asks with max_age=60; the user signed in ten minutes ago and the consent was requested just now.
	form := url.Values{oidc.FormParameterMaximumAge: []string{"60"}}
	requestedAt := time.Now().Add(-2 * time.Second)

	tReauthSignedInSession(t, mock, testUsername, userHandle, time.Now().Add(-10*time.Minute))

	us, err := mock.Ctx.GetSession()
	require.NoError(t, err)

	require.True(t, oidc.RequestFormRequiresLogin(form, requestedAt, us.LastAuthenticatedTime()), "precondition: the re-ask is required")

	tReauthExpectNoBans(mock, testUsername)
	tReauthExpectUser(mock, testUsername, userHandle, authenticator.credential(t, testUsername))
	tReauthExpectSuccess(mock, testUsername)

	FirstFactorReauthenticatePasskeyPOST(mock.Ctx)

	require.Equal(t, fasthttp.StatusOK, mock.Ctx.Response.StatusCode(), string(mock.Ctx.Response.Body()))

	us, err = mock.Ctx.GetSession()
	require.NoError(t, err)

	assert.False(t, oidc.RequestFormRequiresLogin(form, requestedAt, us.LastAuthenticatedTime()), "a fresh passkey must satisfy max_age")
}

func TestReauthenticatePasskeyGETChallengesSignedInUser(t *testing.T) {
	const userHandle = "john-user-handle"

	authenticator := newTReauthAuthenticator(t, "john-passkey", userHandle)

	mock := tReauthMock(t, "")
	defer mock.Close()

	us, err := mock.Ctx.GetSession()
	require.NoError(t, err)

	us.SetOneFactorPassword(time.Now().Add(-time.Hour), &authentication.UserDetails{Username: testUsername}, false)
	require.NoError(t, mock.Ctx.SaveSession(us))

	tReauthExpectUser(mock, testUsername, userHandle, authenticator.credential(t, testUsername))

	FirstFactorReauthenticatePasskeyGET(mock.Ctx)

	require.Equal(t, fasthttp.StatusOK, mock.Ctx.Response.StatusCode(), string(mock.Ctx.Response.Body()))

	var body struct {
		Status string                       `json:"status"`
		Data   protocol.CredentialAssertion `json:"data"`
	}

	require.NoError(t, json.Unmarshal(mock.Ctx.Response.Body(), &body))

	assert.Equal(t, "OK", body.Status)
	assert.Equal(t, protocol.VerificationRequired, body.Data.Response.UserVerification)
	require.Len(t, body.Data.Response.AllowedCredentials, 1, "only the signed-in user's own credentials are offered")
	assert.Equal(t, []byte("john-passkey"), []byte(body.Data.Response.AllowedCredentials[0].CredentialID))

	us, err = mock.Ctx.GetSession()
	require.NoError(t, err)

	require.NotNil(t, us.WebAuthn)
	require.NotNil(t, us.WebAuthn.SessionData)
	assert.Equal(t, []byte(userHandle), us.WebAuthn.SessionData.UserID)
	assert.Equal(t, protocol.VerificationRequired, us.WebAuthn.SessionData.UserVerification)
}

func TestReauthenticatePasskeyGETUserWithoutPasskeyRejected(t *testing.T) {
	mock := tReauthMock(t, "")
	defer mock.Close()

	us, err := mock.Ctx.GetSession()
	require.NoError(t, err)

	us.SetOneFactorPassword(time.Now().Add(-time.Hour), &authentication.UserDetails{Username: testUsername}, false)
	require.NoError(t, mock.Ctx.SaveSession(us))

	mock.StorageMock.EXPECT().LoadWebAuthnUser(mock.Ctx, tReauthRPID, testUsername).Return(nil, nil)

	FirstFactorReauthenticatePasskeyGET(mock.Ctx)

	assert.Equal(t, fasthttp.StatusUnauthorized, mock.Ctx.Response.StatusCode())

	us, err = mock.Ctx.GetSession()
	require.NoError(t, err)

	assert.Nil(t, us.WebAuthn)
}

func TestReauthenticatePasskeyGETAnonymousRejected(t *testing.T) {
	mock := tReauthMock(t, "")
	defer mock.Close()

	FirstFactorReauthenticatePasskeyGET(mock.Ctx)

	assert.Equal(t, fasthttp.StatusUnauthorized, mock.Ctx.Response.StatusCode())
}

func TestReauthenticateWebAuthnWithoutUserVerificationRejectedWhateverTheChallengeSays(t *testing.T) {
	const userHandle = "john-user-handle"

	authenticator := newTReauthAuthenticator(t, "john-passkey", userHandle)

	mock := tReauthMock(t, authenticator.assertion(t, tReauthChallenge, tReauthFlagUP))
	defer mock.Close()

	signedInAt := time.Now().Add(-time.Hour).Truncate(time.Second).UTC()

	tReauthSignedInSession(t, mock, testUsername, userHandle, signedInAt)

	// A challenge whose session data only prefers user verification still never accepts presence alone.
	us, err := mock.Ctx.GetSession()
	require.NoError(t, err)

	us.WebAuthn.SessionData.UserVerification = protocol.VerificationPreferred

	require.NoError(t, mock.Ctx.SaveSession(us))

	tReauthExpectNoBans(mock, testUsername)
	tReauthExpectUser(mock, testUsername, userHandle, authenticator.credential(t, testUsername))
	mock.StorageMock.EXPECT().AppendAuthenticationLog(mock.Ctx, gomock.Any()).Return(nil)

	FirstFactorReauthenticatePasskeyPOST(mock.Ctx)

	assert.Equal(t, fasthttp.StatusUnauthorized, mock.Ctx.Response.StatusCode())

	us, err = mock.Ctx.GetSession()
	require.NoError(t, err)

	assert.Equal(t, signedInAt, us.GetFirstFactorAuthn())
	assert.Nil(t, us.WebAuthn)
}
