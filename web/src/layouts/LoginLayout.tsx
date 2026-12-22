// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

import { ReactNode, useEffect } from "react";

import { useTranslation } from "react-i18next";

import PrivacyPolicyDrawer from "@components/PrivacyPolicyDrawer";
import TypographyWithTooltip from "@components/TypographyWithTooltip";
import { EncodedName } from "@constants/constants";
import { getLogoOverride } from "@utils/Configuration";
import { cn } from "@utils/Styles";

const maxWidthMap: Record<string, string> = {
    lg: "max-w-4xl",
    md: "max-w-2xl",
    sm: "max-w-xl",
    xl: "max-w-6xl",
    xs: "max-w-[444px]",
};

export interface Props {
    id?: string;
    children?: ReactNode;
    title?: null | string;
    titleTooltip?: null | string;
    subtitle?: null | string;
    subtitleTooltip?: null | string;
    maxWidth?: false | string;
}

const LoginLayout = function (props: Props) {
    const { t: translate } = useTranslation();
    const logo = getLogoOverride() ? (
        <img
            src="./static/media/logo.png"
            alt="Logo"
            className="mx-auto my-2 w-16"
            style={{ fill: "var(--custom-icon)" }}
        />
    ) : null;

    useEffect(() => {
        document.title = translate("Login - {{authelia}}", { authelia: atob(String.fromCodePoint(...EncodedName)) });
    }, [translate]);

    const containerMaxWidth = props.maxWidth === false ? "" : (maxWidthMap[props.maxWidth ?? "xs"] ?? "max-w-xs");

    return (
        <div>
            <div id={props.id} className="flex min-h-svh items-center justify-center text-center">
                <div className={cn("mx-auto w-full px-8", containerMaxWidth)}>
                    <div className="flex flex-col items-stretch">
                        {logo ? <div className="w-full p-2">{logo}</div> : null}
                        {props.title ? (
                            <div className="w-full">
                                <TypographyWithTooltip
                                    variant="h5"
                                    value={props.title}
                                    tooltip={props.titleTooltip ?? undefined}
                                />
                            </div>
                        ) : null}
                        {props.subtitle ? (
                            <div className="w-full">
                                <TypographyWithTooltip
                                    variant="h6"
                                    value={props.subtitle}
                                    tooltip={props.subtitleTooltip ?? undefined}
                                />
                            </div>
                        ) : null}
                        <div className="mt-5 py-2">{props.children}</div>
                    </div>
                </div>
                <PrivacyPolicyDrawer />
            </div>
        </div>
    );
};

export default LoginLayout;
