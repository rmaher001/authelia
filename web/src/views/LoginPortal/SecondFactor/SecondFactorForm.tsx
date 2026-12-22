// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

import { lazy, useState } from "react";

import { browserSupportsWebAuthn } from "@simplewebauthn/browser";
import { useTranslation } from "react-i18next";
import { Route, Routes } from "react-router";

import {
    SecondFactorPasswordSubRoute,
    SecondFactorPushSubRoute,
    SecondFactorTOTPSubRoute,
    SecondFactorWebAuthnSubRoute,
    SettingsRoute,
    SettingsTwoFactorAuthenticationSubRoute,
} from "@constants/Routes";
import { useLocalStorageMethodContext } from "@contexts/LocalStorageMethodContext";
import { useNotifications } from "@contexts/NotificationsContext";
import { useFlowPresent } from "@hooks/Flow";
import { useRouterNavigate } from "@hooks/RouterNavigate";
import { useSignOut } from "@hooks/SignOut";
import LoginLayout from "@layouts/LoginLayout";
import { Configuration } from "@models/Configuration";
import { SecondFactorMethod } from "@models/Methods";
import { UserInfo } from "@models/UserInfo";
import { AuthenticationLevel } from "@services/State";
import { setPreferred2FAMethod } from "@services/UserInfo";
import AuthenticatedView from "@views/LoginPortal/AuthenticatedView/AuthenticatedView";
import MethodSelectionDialog from "@views/LoginPortal/SecondFactor/MethodSelectionDialog";

const OneTimePasswordMethod = lazy(() => import("@views/LoginPortal/SecondFactor/OneTimePasswordMethod"));
const PushNotificationMethod = lazy(() => import("@views/LoginPortal/SecondFactor/PushNotificationMethod"));
const WebAuthnMethod = lazy(() => import("@views/LoginPortal/SecondFactor/WebAuthnMethod"));
const PasswordMethod = lazy(() => import("@views/LoginPortal/SecondFactor/PasswordMethod"));

export interface Props {
    authenticationLevel: AuthenticationLevel;
    factorKnowledge: boolean;
    userInfo: UserInfo;
    configuration: Configuration;
    duoSelfEnrollment: boolean;

    onMethodChanged: () => void;
    onAuthenticationSuccess: (_redirectURL: string | undefined) => void;
}

const SecondFactorForm = function (props: Props) {
    const { t: translate } = useTranslation();

    const navigate = useRouterNavigate();
    const doSignOut = useSignOut();
    const flowPresent = useFlowPresent();
    const { localStorageMethodAvailable, setLocalStorageMethod } = useLocalStorageMethodContext();
    const { createErrorNotification } = useNotifications();

    const [methodSelectionOpen, setMethodSelectionOpen] = useState(false);
    const stateWebAuthnSupported = browserSupportsWebAuthn();

    const handleMethodSelectionClick = () => {
        setMethodSelectionOpen(true);
    };

    const handleMethodSelected = async (method: SecondFactorMethod) => {
        if (localStorageMethodAvailable) {
            setLocalStorageMethod(method);
        } else {
            await handleMethodSelectedFallback(method);
        }

        setMethodSelectionOpen(false);
        props.onMethodChanged();
    };

    const handleMethodSelectedFallback = async (method: SecondFactorMethod) => {
        try {
            await setPreferred2FAMethod(method);
        } catch (err) {
            console.error(err);
            createErrorNotification(translate("There was an issue updating preferred second factor method"));
        }
    };

    const signedIn = props.authenticationLevel === AuthenticationLevel.TwoFactor;
    const anyRegistered = props.userInfo.has_totp || props.userInfo.has_webauthn || props.userInfo.has_duo;
    const showMethods = props.factorKnowledge && anyRegistered && props.configuration.available_methods.size > 1;

    // Whatever the method, and with a passkey sign-in none was asked for: nothing is left to ask.
    if (signedIn) return <AuthenticatedView userInfo={props.userInfo} />;

    return (
        <LoginLayout id={"second-factor-stage"}>
            {showMethods ? (
                <MethodSelectionDialog
                    open={methodSelectionOpen}
                    methods={props.configuration.available_methods}
                    webauthn={stateWebAuthnSupported}
                    onClose={() => setMethodSelectionOpen(false)}
                    onClick={handleMethodSelected}
                />
            ) : null}
            <div className="flex flex-col items-center justify-center">
                <div className="w-full">
                    <Routes>
                        <Route
                            path={SecondFactorPasswordSubRoute}
                            element={
                                <PasswordMethod
                                    id="password-method"
                                    authenticationLevel={props.authenticationLevel}
                                    onAuthenticationSuccess={props.onAuthenticationSuccess}
                                />
                            }
                        />
                        <Route
                            path={SecondFactorTOTPSubRoute}
                            element={
                                <OneTimePasswordMethod
                                    id={"one-time-password-method"}
                                    authenticationLevel={props.authenticationLevel}
                                    // Whether the user has a TOTP secret registered already
                                    registered={props.userInfo.has_totp}
                                    onRegisterClick={() => {
                                        navigate(`${SettingsRoute}${SettingsTwoFactorAuthenticationSubRoute}`);
                                    }}
                                    onSignInError={(err) => createErrorNotification(err.message)}
                                    onSignInSuccess={props.onAuthenticationSuccess}
                                />
                            }
                        />
                        <Route
                            path={SecondFactorWebAuthnSubRoute}
                            element={
                                <WebAuthnMethod
                                    id={"webauthn-method"}
                                    authenticationLevel={props.authenticationLevel}
                                    // Whether the user has a WebAuthn device registered already
                                    registered={props.userInfo.has_webauthn}
                                    onRegisterClick={() => {
                                        navigate(`${SettingsRoute}${SettingsTwoFactorAuthenticationSubRoute}`);
                                    }}
                                    onSignInError={(err) => createErrorNotification(err.message)}
                                    onSignInSuccess={props.onAuthenticationSuccess}
                                />
                            }
                        />
                        <Route
                            path={SecondFactorPushSubRoute}
                            element={
                                <PushNotificationMethod
                                    id={"push-notification-method"}
                                    authenticationLevel={props.authenticationLevel}
                                    duoSelfEnrollment={props.duoSelfEnrollment}
                                    registered={props.userInfo.has_duo}
                                    onSelectionClick={props.onMethodChanged}
                                    onSignInError={(err) => createErrorNotification(err.message)}
                                    onSignInSuccess={props.onAuthenticationSuccess}
                                />
                            }
                        />
                    </Routes>
                </div>
                <div className="mt-6 flex flex-col items-center gap-1">
                    {showMethods ? (
                        <button
                            id={"methods-button"}
                            type={"button"}
                            className="cursor-pointer py-2 text-base text-link underline-offset-4 hover:underline disabled:opacity-50"
                            onClick={handleMethodSelectionClick}
                        >
                            {translate("Use another method")}
                        </button>
                    ) : null}
                    {/* Leaves a sign-in started as the wrong user; with a flow present, the flow is kept. */}
                    <button
                        id={"cancel-button"}
                        type={"button"}
                        className="cursor-pointer py-2 text-base text-muted-foreground underline-offset-4 hover:underline disabled:opacity-50"
                        onClick={() => doSignOut(flowPresent)}
                    >
                        {translate("Cancel")}
                    </button>
                </div>
            </div>
        </LoginLayout>
    );
};

export default SecondFactorForm;
