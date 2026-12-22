// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

import { useTranslation } from "react-i18next";

import LogoutButton from "@components/LogoutButton";
import { Button } from "@components/UI/Button";
import { SettingsRoute } from "@constants/Routes";
import { useRouterNavigate } from "@hooks/RouterNavigate";
import MinimalLayout from "@layouts/MinimalLayout";
import { UserInfo } from "@models/UserInfo";

export interface Props {
    userInfo: UserInfo;
}

const AuthenticatedView = function (props: Props) {
    const { t: translate } = useTranslation();
    const navigate = useRouterNavigate();

    return (
        <MinimalLayout id={"authenticated-view"} title={props.userInfo.display_name}>
            <div id="authenticated-stage" className="flex flex-col gap-2">
                <Button id="settings-button" className="w-full" onClick={() => navigate(SettingsRoute)}>
                    {translate("Settings")}
                </Button>
                <LogoutButton />
            </div>
        </MinimalLayout>
    );
};

export default AuthenticatedView;
