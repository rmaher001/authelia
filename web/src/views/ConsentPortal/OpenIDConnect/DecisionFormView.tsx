// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

import { ReactNode, useActionState, useCallback, useEffect, useMemo, useRef, useState } from "react";

import { BroadcastChannel } from "broadcast-channel";
import { useFormStatus } from "react-dom";
import { useTranslation } from "react-i18next";

import LogoutButton from "@components/LogoutButton";
import PasskeyIcon from "@components/PasskeyIcon";
import SwitchUserButton from "@components/SwitchUserButton";
import { Button, ButtonColor } from "@components/UI/Button";
import { Card } from "@components/UI/Card";
import { FieldError } from "@components/UI/Field";
import { Separator } from "@components/UI/Separator";
import { Spinner } from "@components/UI/Spinner";
import { Tooltip, TooltipContent, TooltipProvider, TooltipTrigger } from "@components/UI/Tooltip";
import { ConsentCompletionSubRoute, ConsentRoute, IndexRoute } from "@constants/Routes";
import {
    Decision,
    DecisionAccepted,
    DecisionRejected,
    Flow,
    SubFlow,
    SubFlowNameDeviceAuthorization,
} from "@constants/SearchParams";
import { useNotifications } from "@contexts/NotificationsContext";
import { useFlow } from "@hooks/Flow";
import { useUserCode } from "@hooks/OpenIDConnect";
import { useRedirector } from "@hooks/Redirector";
import { useRouterNavigate } from "@hooks/RouterNavigate";
import LoginLayout from "@layouts/LoginLayout";
import { UserInfo } from "@models/UserInfo";
import { AssertionResult, AssertionResultFailureString } from "@models/WebAuthn";
import {
    ConsentGetResponseBody,
    getConsentResponse,
    postConsentResponseAccept,
    postConsentResponseReject,
    putDeviceCodeFlowUserCode,
} from "@services/ConsentOpenIDConnect";
import { postFirstFactorReauthenticate } from "@services/Password";
import { AutheliaState, AuthenticationLevel } from "@services/State";
import {
    getWebAuthnReauthenticateOptions,
    getWebAuthnResult,
    postWebAuthnReauthenticateResponse,
} from "@services/WebAuthn";
import { getPasskeyLogin } from "@utils/Configuration";
import { waitForDocumentFocus } from "@utils/DocumentFocus";
import DecisionFormPreConfiguration from "@views/ConsentPortal/OpenIDConnect/DecisionFormPreConfiguration";
import DecisionFormReauthentication, {
    Props as ReauthenticationProps,
} from "@views/ConsentPortal/OpenIDConnect/DecisionFormReauthentication";
import DecisionFormRequest from "@views/ConsentPortal/OpenIDConnect/DecisionFormRequest";
import LoadingPage from "@views/LoadingPage/LoadingPage";

const FieldDecision = "decision";

const DecisionAccept = "accept";
const DecisionDeny = "deny";
const DecisionAuthenticate = "authenticate";
const DecisionCancel = "cancel";

const DirectPasskeyFocusTimeout = 3000;

type Step = "authenticate" | "decision";

export interface Props {
    state: AutheliaState;
    userInfo?: UserInfo;
}

function DecisionFormView({ state, userInfo }: Props) {
    const { t: translate } = useTranslation(["consent", "portal", "settings"]);

    const { createErrorNotification } = useNotifications();
    const navigate = useRouterNavigate();
    const redirect = useRedirector();
    const { flow, id: flowID, subflow } = useFlow();
    const userCode = useUserCode();

    const [response, setResponse] = useState<ConsentGetResponseBody>();
    const [error, setError] = useState<any>(undefined);
    const [claims, setClaims] = useState<string[]>([]);
    const [preConfigure, setPreConfigure] = useState(false);
    const [step, setStep] = useState<Step>("decision");
    const [password, setPassword] = useState("");
    const [errorPassword, setErrorPassword] = useState(false);
    const [failure, setFailure] = useState<null | string>(null);
    const [passkeyPending, setPasskeyPending] = useState(false);
    const [implicitReask, setImplicitReask] = useState(false);
    const [directPasskeyFailed, setDirectPasskeyFailed] = useState(false);
    const [passwordOpen, setPasswordOpen] = useState(false);

    const loginChannel = useMemo(() => new BroadcastChannel<boolean>("login"), []);

    // The re-ask offers the passkey when this user has a WebAuthn credential and passkey sign-in is enabled; the server
    // then accepts a fresh, user-verified assertion by one of the signed-in user's own credentials.
    const passkeyOffered = !!userInfo?.has_webauthn && getPasskeyLogin();

    // A re-ask for an implicit client has nothing to consent to, so when the passkey is offered the ceremony starts as
    // soon as the consent is loaded, with no decision and no prompt. If the browser refuses to start it without a user
    // gesture, or it fails or is cancelled, the passkey button takes its place, with the password behind a link, and the
    // ceremony is not started again by itself. The server accepts exactly what it accepts from the button.
    const directPasskey = implicitReask && passkeyOffered && !directPasskeyFailed;

    const passwordRef = useRef<HTMLInputElement | null>(null);
    const responseRef = useRef<ConsentGetResponseBody | undefined>(undefined);
    const directPasskeyStartedRef = useRef(false);

    responseRef.current = response;

    useEffect(() => {
        if (state.authentication_level === AuthenticationLevel.Unauthenticated) {
            navigate(IndexRoute);
        } else if (flowID || userCode) {
            getConsentResponse(flowID, userCode)
                .then((r) => {
                    setResponse(r);
                    setClaims(r.claims || []);
                    setImplicitReask(r.require_login && !!r.implicit_consent);
                })
                .catch((error) => {
                    setError(error);
                });
        } else {
            navigate(IndexRoute);
        }
    }, [flowID, navigate, state.authentication_level, userCode]);

    useEffect(() => {
        if (error) {
            navigate(IndexRoute);
            console.error(`Unable to display consent screen: ${error.message}`);
        }
    }, [navigate, error]);

    const focusPassword = useCallback(() => {
        if (passwordRef.current === null) return;

        passwordRef.current.focus();
    }, [passwordRef]);

    useEffect(() => {
        if ((step !== "authenticate" && !implicitReask) || (passkeyOffered && !passwordOpen)) return;

        const timeout = setTimeout(() => focusPassword(), 10);

        return () => clearTimeout(timeout);
    }, [focusPassword, implicitReask, passkeyOffered, passwordOpen, step]);

    const navigateCompletion = useCallback(
        (decision: string) => {
            const query = new URLSearchParams();

            if (flow) {
                query.set(Flow, flow);
            }

            if (subflow) {
                query.set(SubFlow, subflow);
            }

            query.set(Decision, decision);

            navigate(ConsentRoute + ConsentCompletionSubRoute, false, false, false, query);
        },
        [flow, navigate, subflow],
    );

    // Returns true when the acceptance was submitted and the user is on the way to the next page.
    const submitAcceptance = useCallback(async () => {
        const response = responseRef.current;

        if (!response) {
            return false;
        }

        const res = await postConsentResponseAccept(
            preConfigure,
            response.client_id,
            claims,
            flowID,
            subflow,
            userCode,
        );

        if (subflow === SubFlowNameDeviceAuthorization) {
            if (res.flow_id && userCode) {
                await putDeviceCodeFlowUserCode(res.flow_id, userCode);

                navigateCompletion(DecisionAccepted);

                return true;
            }

            createErrorNotification(translate("Failed to submit the user code"));
        } else if (res.redirect_uri) {
            redirect(res.redirect_uri);

            return true;
        } else {
            createErrorNotification(translate("Failed to redirect you", { ns: "portal" }));
        }

        return false;
    }, [
        claims,
        createErrorNotification,
        flowID,
        navigateCompletion,
        preConfigure,
        redirect,
        subflow,
        translate,
        userCode,
    ]);

    const handleAccept = useCallback(async () => {
        const response = responseRef.current;

        if (!response) {
            return;
        }

        if (response.require_login) {
            setStep("authenticate");

            return;
        }

        await submitAcceptance();
    }, [submitAcceptance]);

    const handleAuthenticate = useCallback(async () => {
        const response = responseRef.current;

        if (!response) {
            return;
        }

        if (password.length === 0) {
            setErrorPassword(true);

            focusPassword();

            return;
        }

        const fail = (message: string) => {
            setFailure(message);
            setPassword("");
            focusPassword();
        };

        try {
            await postFirstFactorReauthenticate(password, undefined, undefined, flowID, flow, subflow, userCode);
            await loginChannel.postMessage(true);
        } catch (err) {
            console.error(err);

            // The fallback shows no user, so a wrong password says whose is expected.
            fail(
                implicitReask
                    ? translate("Incorrect password for {{user}}", { ns: "portal", user: userInfo?.display_name })
                    : translate("Incorrect password", { ns: "portal" }),
            );

            return;
        }

        const r = await getConsentResponse(flowID, userCode);

        setResponse(r);

        if (r.require_login) {
            fail(translate("Failed to confirm your identity", { ns: "portal" }));

            return;
        }

        await submitAcceptance();
    }, [
        flow,
        flowID,
        focusPassword,
        implicitReask,
        loginChannel,
        password,
        subflow,
        submitAcceptance,
        translate,
        userCode,
        userInfo?.display_name,
    ]);

    // Returns true when the passkey re-authenticated the user and the acceptance was submitted.
    const handlePasskey = useCallback(async (): Promise<boolean> => {
        const response = responseRef.current;

        if (!response) {
            return false;
        }

        setErrorPassword(false);
        setFailure(null);

        let options;

        try {
            const status = await getWebAuthnReauthenticateOptions();

            if (status.status !== 200 || status.options == null) {
                setFailure(translate("Failed to start the passkey sign in", { ns: "portal" }));

                return false;
            }

            options = status.options;
        } catch (err) {
            console.error(err);

            setFailure(translate("Failed to start the passkey sign in", { ns: "portal" }));

            return false;
        }

        const result = await getWebAuthnResult(options);

        // The fallback of an implicit re-ask already says all there is to say about a ceremony the browser did not start
        // or the user cancelled: the passkey button. The browser does not tell the two apart.
        if (implicitReask && result.result === AssertionResult.FailureUserConsent) {
            return false;
        }

        if (result.result !== AssertionResult.Success || result.response == null) {
            setFailure(
                translate(
                    result.result === AssertionResult.Success
                        ? "The browser did not respond with the expected attestation data"
                        : AssertionResultFailureString(result.result),
                    { ns: "portal" },
                ),
            );

            return false;
        }

        try {
            const res = await postWebAuthnReauthenticateResponse(
                result.response,
                undefined,
                undefined,
                flowID,
                flow,
                subflow,
                userCode,
            );

            if (res.status !== 200 || res.data.status !== "OK") {
                setFailure(translate("The server rejected the passkey", { ns: "portal" }));

                return false;
            }

            await loginChannel.postMessage(true);
        } catch (err) {
            console.error(err);

            setFailure(translate("The server rejected the passkey", { ns: "portal" }));

            return false;
        }

        const r = await getConsentResponse(flowID, userCode);

        setResponse(r);

        if (r.require_login) {
            setFailure(translate("Failed to confirm your identity", { ns: "portal" }));

            return false;
        }

        return await submitAcceptance();
    }, [flow, flowID, implicitReask, loginChannel, subflow, submitAcceptance, translate, userCode]);

    // The passkey button is not a submit button: implicit submission (Enter in the password field, or a password
    // manager submitting) always uses the form's first submit button, which must stay the password's Submit.
    const handlePasskeyClick = useCallback(async () => {
        if (passkeyPending) return;

        setPasskeyPending(true);

        try {
            await handlePasskey();
        } catch (err) {
            console.error(err);

            createErrorNotification(translate("An unexpected error occurred", { ns: "portal" }));
        } finally {
            setPasskeyPending(false);
        }
    }, [createErrorNotification, handlePasskey, passkeyPending, translate]);

    useEffect(() => {
        if (!directPasskey || directPasskeyStartedRef.current) return;

        directPasskeyStartedRef.current = true;

        (async () => {
            let accepted = false;

            try {
                // Safari refuses a passkey request from a page without the focus, and shows nothing: a link tapped in
                // another app loads this page while Safari is still coming to the front.
                await waitForDocumentFocus(DirectPasskeyFocusTimeout);

                accepted = await handlePasskey();
            } catch (err) {
                console.error(err);

                setFailure(translate("An unexpected error occurred", { ns: "portal" }));
            }

            if (!accepted) {
                setDirectPasskeyFailed(true);
            }
        })();
    }, [directPasskey, handlePasskey, translate]);

    const handleCancel = useCallback(() => {
        setStep("decision");
        setPassword("");
        setErrorPassword(false);
        setFailure(null);
    }, []);

    const handleReject = useCallback(async () => {
        const response = responseRef.current;

        if (!response) {
            return;
        }

        const res = await postConsentResponseReject(response.client_id, flowID, subflow, userCode);

        if (subflow === SubFlowNameDeviceAuthorization) {
            navigateCompletion(DecisionRejected);
        } else if (res.redirect_uri) {
            redirect(res.redirect_uri);
        } else {
            createErrorNotification(translate("Failed to redirect you", { ns: "portal" }));
        }
    }, [createErrorNotification, flowID, navigateCompletion, redirect, subflow, translate, userCode]);

    const handlePasswordChange = useCallback((value: string) => {
        setErrorPassword(false);
        setFailure(null);
        setPassword(value);
    }, []);

    const [, submitDecision] = useActionState(async (_: null, data: FormData) => {
        try {
            switch (data.get(FieldDecision)) {
                case DecisionDeny:
                    await handleReject();

                    break;
                case DecisionAuthenticate:
                    await handleAuthenticate();

                    break;
                case DecisionCancel:
                    handleCancel();

                    break;
                default:
                    await handleAccept();

                    break;
            }
        } catch (err) {
            console.error(err);

            createErrorNotification(translate("An unexpected error occurred", { ns: "portal" }));
        }

        return null;
    }, null);

    if (!userInfo || response === undefined) {
        return (
            <div>
                <LoadingPage />
            </div>
        );
    }

    const clientName = response.client_description || response.client_id;

    if (directPasskey) {
        return (
            <LoginLayout id={"openid-consent-passkey-stage"} title={clientName}>
                <div className="flex w-full justify-center">
                    <Spinner data-testid={"spinner"} size={24} className="h-6 w-6" />
                </div>
            </LoginLayout>
        );
    }

    const passwordField = (
        <DecisionFormReauthenticationField
            ref={passwordRef}
            value={password}
            error={errorPassword}
            failure={failure}
            onChange={handlePasswordChange}
        />
    );

    // Nothing to consent to and the user is already known, so the fallback names what is being opened and asks for one
    // thing: the passkey, or, once chosen, the password.
    if (implicitReask) {
        return (
            <LoginLayout id={"openid-consent-passkey-fallback-stage"} title={clientName}>
                <form action={submitDecision} className="flex w-full flex-col gap-4">
                    {passwordOpen || !passkeyOffered ? (
                        <>
                            {passwordField}
                            <DecisionFormButton
                                id={"openid-consent-authenticate"}
                                decision={DecisionAuthenticate}
                                color={"primary"}
                            >
                                {translate("Sign in", { ns: "portal" })}
                            </DecisionFormButton>
                        </>
                    ) : (
                        <>
                            <DecisionFormPasskeyButton active={passkeyPending} onClick={handlePasskeyClick}>
                                {translate("Use your passkey", { ns: "portal" })}
                            </DecisionFormPasskeyButton>
                            {failure ? <FieldError>{failure}</FieldError> : null}
                            <button
                                id={"openid-consent-use-password"}
                                type={"button"}
                                disabled={passkeyPending}
                                className="cursor-pointer py-2 text-base text-link underline-offset-4 hover:underline disabled:opacity-50"
                                onClick={() => setPasswordOpen(true)}
                            >
                                {translate("Use a password instead", { ns: "portal" })}
                            </button>
                        </>
                    )}
                </form>
            </LoginLayout>
        );
    }

    const authenticating = step === "authenticate";

    return (
        <LoginLayout
            id={"openid-consent-decision-stage"}
            title={`${translate("Hi", { ns: "portal" })} ${userInfo.display_name}`}
            subtitle={translate("Consent Request")}
            maxWidth={"sm"}
        >
            <div className="flex w-full flex-col gap-4">
                <div className="flex w-full items-center justify-center">
                    <LogoutButton />
                    <div className="flex h-4 items-center">
                        <Separator orientation={"vertical"} />
                    </div>
                    <SwitchUserButton />
                </div>
                <form action={submitDecision} className="flex w-full flex-col gap-6">
                    <DecisionFormRequest
                        response={response}
                        claims={claims}
                        onChangeClaims={setClaims}
                        collapsible={authenticating}
                    />
                    <div className="flex w-full flex-col gap-3">
                        {authenticating ? (
                            <Card className="gap-0 px-4 py-4">
                                <p className="mb-2 text-left text-sm text-muted-foreground">
                                    {passkeyOffered
                                        ? translate(
                                              "Use your passkey or enter your password to confirm your identity",
                                              {
                                                  ns: "portal",
                                              },
                                          )
                                        : translate("Enter your password to confirm your identity", { ns: "portal" })}
                                </p>
                                {passkeyOffered ? (
                                    <>
                                        <DecisionFormPasskeyButton active={passkeyPending} onClick={handlePasskeyClick}>
                                            {translate("Use your passkey", { ns: "portal" })}
                                        </DecisionFormPasskeyButton>
                                        <div className="relative flex items-center py-2">
                                            <Separator className="flex-1" />
                                            <span className="px-3 text-sm uppercase text-muted-foreground">
                                                {translate("or", { ns: "portal" })}
                                            </span>
                                            <Separator className="flex-1" />
                                        </div>
                                    </>
                                ) : null}
                                {passwordField}
                            </Card>
                        ) : (
                            <DecisionFormPreConfiguration
                                pre_configuration={response.pre_configuration}
                                checked={preConfigure}
                                onChangePreConfiguration={setPreConfigure}
                            />
                        )}
                        <div className="grid grid-cols-2 gap-2">
                            {authenticating ? (
                                <>
                                    <DecisionFormButton
                                        id={"openid-consent-authenticate"}
                                        decision={DecisionAuthenticate}
                                        disabled={passkeyPending}
                                        color={"primary"}
                                        tooltip={translate("You must reauthenticate to be able to give consent")}
                                    >
                                        {translate("Submit", { ns: "settings" })}
                                    </DecisionFormButton>
                                    <DecisionFormButton
                                        id={"openid-consent-cancel"}
                                        decision={DecisionCancel}
                                        disabled={passkeyPending}
                                        color={"secondary"}
                                        variant={"outline"}
                                        formNoValidate
                                        tooltip={translate("Return to the consent request")}
                                    >
                                        {translate("Cancel", { ns: "portal" })}
                                    </DecisionFormButton>
                                </>
                            ) : (
                                <>
                                    <DecisionFormButton
                                        id={"openid-consent-accept"}
                                        decision={DecisionAccept}
                                        color={"primary"}
                                        tooltip={translate("Accept this consent request")}
                                    >
                                        {translate("Accept", { ns: "portal" })}
                                    </DecisionFormButton>
                                    <DecisionFormButton
                                        id={"openid-consent-deny"}
                                        decision={DecisionDeny}
                                        color={"secondary"}
                                        variant={"outline"}
                                        formNoValidate
                                        tooltip={translate("Deny this consent request")}
                                    >
                                        {translate("Deny", { ns: "portal" })}
                                    </DecisionFormButton>
                                </>
                            )}
                        </div>
                    </div>
                </form>
            </div>
        </LoginLayout>
    );
}

function DecisionFormReauthenticationField(props: Omit<ReauthenticationProps, "disabled">) {
    const { pending } = useFormStatus();

    return <DecisionFormReauthentication {...props} disabled={pending} />;
}

interface DecisionFormPasskeyButtonProps {
    active: boolean;
    children: ReactNode;
    onClick: () => void;
}

function DecisionFormPasskeyButton({ active, children, onClick }: DecisionFormPasskeyButtonProps) {
    const { pending } = useFormStatus();

    return (
        <Button
            id={"openid-consent-passkey"}
            type={"button"}
            className="w-full"
            disabled={pending || active}
            variant={"default"}
            onClick={onClick}
        >
            <PasskeyIcon />
            {children}
            {active ? <Spinner data-testid={"spinner"} size={20} className="ml-2 h-5 w-5" /> : null}
        </Button>
    );
}

interface DecisionFormButtonProps {
    children: ReactNode;
    color: ButtonColor;
    variant?: "default" | "outline";
    decision: string;
    disabled?: boolean;
    formNoValidate?: boolean;
    id: string;
    tooltip?: string;
}

function DecisionFormButton({
    children,
    color,
    decision,
    disabled,
    formNoValidate,
    id,
    tooltip,
    variant = "default",
}: DecisionFormButtonProps) {
    const { data, pending } = useFormStatus();

    const active = pending && data?.get(FieldDecision) === decision;

    const button = (
        <Button
            id={id}
            type={"submit"}
            name={FieldDecision}
            value={decision}
            formNoValidate={formNoValidate}
            className="w-full"
            disabled={disabled || pending}
            variant={variant}
            color={color}
        >
            {children}
            {active ? <Spinner data-testid={"spinner"} size={20} className="ml-2 h-5 w-5" /> : null}
        </Button>
    );

    if (!tooltip) return button;

    return (
        <TooltipProvider>
            <Tooltip>
                <TooltipTrigger render={<span>{button}</span>} />
                <TooltipContent sideOffset={8}>{tooltip}</TooltipContent>
            </Tooltip>
        </TooltipProvider>
    );
}

export default DecisionFormView;
