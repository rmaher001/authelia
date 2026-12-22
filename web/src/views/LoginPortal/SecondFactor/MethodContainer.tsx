// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

import { Fragment, ReactNode } from "react";

import { useTranslation } from "react-i18next";

import { Button } from "@components/UI/Button";
import Authenticated from "@views/LoginPortal/Authenticated";

export enum State {
    ALREADY_AUTHENTICATED = 1,
    NOT_REGISTERED = 2,
    METHOD = 3,
}

export interface Props {
    id: string;
    title: string;
    duoSelfEnrollment: boolean;
    registered: boolean;
    explanation: string;
    state: State;
    children: ReactNode;

    onRegisterClick?: () => void;
    onSelectClick?: () => void;
}

const DefaultMethodContainer = function (props: Props) {
    const { t: translate } = useTranslation();

    let registerMessage;
    if (props.registered) {
        registerMessage = props.title === translate("Push Notification") ? "" : translate("Manage devices");
    } else {
        registerMessage = translate("Register device");
    }

    // While a registered factor is being asked for, the page asks for that and nothing else.
    const showRegister =
        !!props.onRegisterClick &&
        !(props.registered && props.state === State.METHOD && props.title !== translate("Push Notification"));

    let container: ReactNode;
    let stateClass: string = "";
    switch (props.state) {
        case State.ALREADY_AUTHENTICATED:
            container = <Authenticated />;
            stateClass = "state-already-authenticated";
            break;
        case State.NOT_REGISTERED:
            container = <NotRegisteredContainer title={props.title} duoSelfEnrollment={props.duoSelfEnrollment} />;
            stateClass = "state-not-registered";
            break;
        case State.METHOD:
            container = <MethodContainer explanation={props.explanation}>{props.children}</MethodContainer>;
            stateClass = "state-method";
            break;
    }

    return (
        <div id={props.id}>
            {props.state === State.ALREADY_AUTHENTICATED ? null : (
                <h1 className="text-[1.75rem] leading-tight font-semibold tracking-tight">
                    {props.state === State.NOT_REGISTERED ? translate("Set up sign-in") : props.title}
                </h1>
            )}
            <div id={"2fa-container"} className={`${stateClass} py-5`}>
                <div className="flex w-full flex-col items-center justify-center gap-4">{container}</div>
            </div>
            {props.onSelectClick && props.registered ? (
                <button
                    id={"selection-link"}
                    className="cursor-pointer py-2 text-base text-link underline-offset-4 hover:underline disabled:opacity-50"
                    onClick={props.onSelectClick}
                >
                    {translate("Select a Device")}
                </button>
            ) : null}
            {(showRegister && props.title !== "Push Notification") ||
            (showRegister && props.title === "Push Notification" && props.duoSelfEnrollment) ? (
                <Button
                    id={"register-link"}
                    className="w-full"
                    variant={props.registered ? "ghost" : "default"}
                    color={"primary"}
                    onClick={props.onRegisterClick}
                >
                    {registerMessage}
                </Button>
            ) : null}
        </div>
    );
};

interface NotRegisteredContainerProps {
    readonly title: string;
    readonly duoSelfEnrollment: boolean;
}

function NotRegisteredContainer(props: NotRegisteredContainerProps) {
    const { t: translate } = useTranslation();
    let infoText;
    if (props.title === translate("Push Notification")) {
        infoText = props.duoSelfEnrollment
            ? translate("Register a device to finish signing in")
            : translate("Contact your administrator to register a device");
    } else {
        infoText = translate("Register a device to finish signing in");
    }

    return (
        <Fragment>
            <p className="text-muted-foreground">{infoText}</p>
        </Fragment>
    );
}

interface MethodContainerProps {
    readonly explanation: string;
    readonly children: ReactNode;
}

function MethodContainer(props: MethodContainerProps) {
    return (
        <Fragment>
            {props.explanation ? <p className="text-muted-foreground">{props.explanation}</p> : null}
            <div className="w-full">{props.children}</div>
        </Fragment>
    );
}

export default DefaultMethodContainer;
