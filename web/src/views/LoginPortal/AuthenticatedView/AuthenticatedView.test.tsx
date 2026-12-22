// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

import { fireEvent, render, screen } from "@testing-library/react";

import AuthenticatedView from "@views/LoginPortal/AuthenticatedView/AuthenticatedView";

const mocks = vi.hoisted(() => ({ navigate: vi.fn() }));

vi.mock("@hooks/RouterNavigate", () => ({
    useRouterNavigate: () => mocks.navigate,
}));

vi.mock("react-i18next", () => ({
    useTranslation: () => ({ t: (key: string) => key }),
}));

vi.mock("@components/LogoutButton", () => ({
    default: () => <button data-testid="logout-button">Logout</button>,
}));

vi.mock("@layouts/MinimalLayout", () => ({
    default: (props: any) => (
        <div data-testid="minimal-layout" data-title={props.title} data-id={props.id}>
            {props.children}
        </div>
    ),
}));

vi.mock("@views/LoginPortal/Authenticated", () => ({
    default: () => <div data-testid="authenticated" />,
}));

it("shows only who is signed in, the settings and the log out", () => {
    render(<AuthenticatedView userInfo={{ display_name: "John", emails: [], groups: [], method: "totp" } as any} />);
    expect(screen.getByTestId("minimal-layout")).toHaveAttribute("data-title", "John");
});

it("offers settings and log out, without a card", () => {
    render(<AuthenticatedView userInfo={{ display_name: "Jane", emails: [], groups: [], method: "totp" } as any} />);
    expect(screen.getByTestId("logout-button")).toBeInTheDocument();
    expect(screen.queryByTestId("authenticated")).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Settings" }));
    expect(mocks.navigate).toHaveBeenCalledWith("/settings");
});

it("gives the layout an identifier of its own rather than the one Authenticated carries", () => {
    render(<AuthenticatedView userInfo={{ display_name: "John", emails: [], groups: [], method: "totp" } as any} />);
    expect(screen.getByTestId("minimal-layout")).toHaveAttribute("data-id", "authenticated-view");
});
