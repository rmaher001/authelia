// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";

import { AssertionResult } from "@models/WebAuthn";
import {
    getConsentResponse,
    postConsentResponseAccept,
    postConsentResponseReject,
    putDeviceCodeFlowUserCode,
} from "@services/ConsentOpenIDConnect";
import { postFirstFactorReauthenticate } from "@services/Password";
import { AuthenticationLevel } from "@services/State";
import {
    getWebAuthnReauthenticateOptions,
    getWebAuthnResult,
    postWebAuthnReauthenticateResponse,
} from "@services/WebAuthn";
import { getPasskeyLogin } from "@utils/Configuration";
import DecisionFormView from "@views/ConsentPortal/OpenIDConnect/DecisionFormView";

const mocks = vi.hoisted(() => ({
    createErrorNotification: vi.fn(),
    flow: { flow: "openid-connect", id: null as null | string, subflow: null as null | string },
    layoutProps: { current: null as any },
    navigate: vi.fn(),
    redirect: vi.fn(),
    resetNotification: vi.fn(),
    userCode: { current: null as null | string },
}));

vi.mock("react-i18next", () => ({
    useTranslation: () => ({
        t: (key: string, options?: Record<string, string>) =>
            key.replace(/\{\{(\w+)\}\}/g, (_match, name) => options?.[name] ?? ""),
    }),
}));

vi.mock("broadcast-channel", () => {
    class MockBroadcastChannel {
        addEventListener = vi.fn();
        postMessage = vi.fn();
    }

    return { BroadcastChannel: MockBroadcastChannel };
});

vi.mock("@hooks/Flow", () => ({
    useFlow: () => mocks.flow,
}));

vi.mock("@hooks/OpenIDConnect", () => ({
    useUserCode: () => mocks.userCode.current,
}));

vi.mock("@hooks/Redirector", () => ({
    useRedirector: () => mocks.redirect,
}));

vi.mock("@hooks/RouterNavigate", () => ({
    useRouterNavigate: () => mocks.navigate,
}));

vi.mock("@contexts/NotificationsContext", () => ({
    useNotifications: () => ({
        createErrorNotification: mocks.createErrorNotification,
        resetNotification: mocks.resetNotification,
    }),
}));

vi.mock("@services/CapsLock", () => ({
    IsCapsLockModified: vi.fn(() => null),
}));

vi.mock("@services/ConsentOpenIDConnect", () => ({
    formatClaim: (translated: string, claim: string) => translated || claim,
    formatScope: (translated: string, scope: string) => translated || scope,
    getConsentResponse: vi.fn(),
    postConsentResponseAccept: vi.fn(),
    postConsentResponseReject: vi.fn(),
    putDeviceCodeFlowUserCode: vi.fn(),
}));

vi.mock("@services/Password", () => ({
    postFirstFactorReauthenticate: vi.fn(),
}));

vi.mock("@services/WebAuthn", () => ({
    getWebAuthnReauthenticateOptions: vi.fn(),
    getWebAuthnResult: vi.fn(),
    postWebAuthnReauthenticateResponse: vi.fn(),
}));

vi.mock("@utils/Configuration", async (importOriginal) => ({
    ...(await importOriginal<typeof import("@utils/Configuration")>()),
    getPasskeyLogin: vi.fn(() => false),
}));

vi.mock("@layouts/LoginLayout", () => ({
    default: (props: any) => {
        mocks.layoutProps.current = props;

        return <div data-testid="login-layout">{props.children}</div>;
    },
}));

vi.mock("@components/LogoutButton", () => ({
    default: () => <button data-testid="logout-button">Logout</button>,
}));

vi.mock("@components/SwitchUserButton", () => ({
    default: () => <button data-testid="switch-user-button">Switch User</button>,
}));

vi.mock("@views/LoadingPage/LoadingPage", () => ({
    default: () => <div data-testid="loading-page" />,
}));

const userInfo = { display_name: "Test User", emails: ["test@example.com"], groups: [] } as any;

const response = (overrides: Partial<any> = {}) => ({
    audience: [],
    claims: null,
    client_description: "Test Client",
    client_id: "test-client",
    essential_claims: null,
    implicit_consent: false,
    pre_configuration: false,
    require_login: false,
    resource: [],
    scopes: ["openid", "profile"],
    ...overrides,
});

const completionQuery = (decision: string) => {
    const query = new URLSearchParams();

    query.set("flow", "openid-connect");
    query.set("subflow", "device_authorization");
    query.set("decision", decision);

    return query;
};

const renderView = (level: AuthenticationLevel = AuthenticationLevel.TwoFactor) =>
    render(<DecisionFormView state={{ authentication_level: level } as any} userInfo={userInfo} />);

const renderLoaded = async (body: any = response(), level: AuthenticationLevel = AuthenticationLevel.TwoFactor) => {
    vi.mocked(getConsentResponse).mockResolvedValue(body);

    const utils = renderView(level);

    await waitFor(() => expect(screen.getByTestId("login-layout")).toBeInTheDocument());

    return utils;
};

const acceptToReauthentication = async () => {
    await act(async () => {
        fireEvent.click(screen.getByRole("button", { name: /Accept/ }));
    });

    await screen.findByRole("button", { name: /Cancel/ });
};

const cancelReauthentication = async () => {
    await act(async () => {
        fireEvent.click(screen.getByRole("button", { name: /Cancel/ }));
    });

    await screen.findByRole("button", { name: /Accept/ });
};

beforeEach(() => {
    vi.clearAllMocks();

    mocks.flow.flow = "openid-connect";
    mocks.flow.id = "flow-1";
    mocks.flow.subflow = null;
    mocks.userCode.current = null;
    mocks.layoutProps.current = null;

    vi.spyOn(console, "error").mockImplementation(() => {});

    vi.mocked(getConsentResponse).mockResolvedValue(undefined as any);
    vi.mocked(postConsentResponseAccept).mockResolvedValue({ redirect_uri: "https://app.example.com/callback" });
    vi.mocked(postConsentResponseReject).mockResolvedValue({ redirect_uri: "https://app.example.com/denied" });
    vi.mocked(getPasskeyLogin).mockReturnValue(false);
});

afterEach(() => {
    vi.restoreAllMocks();
});

it("renders the loading page while the consent response is not loaded", () => {
    renderView();

    expect(screen.getByTestId("loading-page")).toBeInTheDocument();
});

it("renders the loading page when the user info is not loaded", async () => {
    vi.mocked(getConsentResponse).mockResolvedValue(response());

    render(<DecisionFormView state={{ authentication_level: AuthenticationLevel.TwoFactor } as any} />);

    await waitFor(() => expect(getConsentResponse).toHaveBeenCalled());

    expect(screen.getByTestId("loading-page")).toBeInTheDocument();
});

it("navigates to the index route when unauthenticated", () => {
    renderView(AuthenticationLevel.Unauthenticated);

    expect(mocks.navigate).toHaveBeenCalledWith("/");
    expect(getConsentResponse).not.toHaveBeenCalled();
});

it("navigates to the index route when there is no flow id or user code", () => {
    mocks.flow.id = null;

    renderView();

    expect(mocks.navigate).toHaveBeenCalledWith("/");
    expect(getConsentResponse).not.toHaveBeenCalled();
});

it("requests the consent response with the flow id and user code", async () => {
    mocks.userCode.current = "ABCD-1234";

    await renderLoaded();

    expect(getConsentResponse).toHaveBeenCalledWith("flow-1", "ABCD-1234");
});

it("navigates to the index route when the consent response fails", async () => {
    vi.mocked(getConsentResponse).mockRejectedValue(new Error("boom"));

    renderView();

    await waitFor(() => expect(mocks.navigate).toHaveBeenCalledWith("/"));
});

it("renders the client description and client id", async () => {
    await renderLoaded();

    expect(screen.getByTestId("openid-consent-client-name")).toHaveTextContent("Test Client");
    expect(screen.getByText("test-client")).toBeInTheDocument();
});

it("renders the requested scopes", async () => {
    await renderLoaded();

    expect(document.getElementById("scope-openid")).toBeInTheDocument();
    expect(document.getElementById("scope-profile")).toBeInTheDocument();
});

it("renders the requested claims", async () => {
    await renderLoaded(response({ claims: ["name"], essential_claims: ["sub"] }));

    expect(document.getElementById("claim-sub-essential")).toBeInTheDocument();
    expect(document.getElementById("claim-name")).toBeInTheDocument();
});

it("renders the requested audience", async () => {
    await renderLoaded(response({ audience: ["https://api.example.com"] }));

    expect(document.getElementById("openid-consent-audience")).toBeInTheDocument();
    expect(screen.getByText("https://api.example.com")).toBeInTheDocument();
});

it("renders the requested resource", async () => {
    await renderLoaded(response({ resource: ["https://files.example.com"] }));

    expect(document.getElementById("openid-consent-resource")).toBeInTheDocument();
    expect(screen.getByText("https://files.example.com")).toBeInTheDocument();
});

it("omits the audience section when the audience is empty", async () => {
    await renderLoaded(response({ audience: [] }));

    expect(document.getElementById("openid-consent-audience")).not.toBeInTheDocument();
});

it("omits the resource section when the resource is null", async () => {
    await renderLoaded(response({ resource: null }));

    expect(document.getElementById("openid-consent-resource")).not.toBeInTheDocument();
});

it("omits the claims section when there are no claims", async () => {
    await renderLoaded();

    expect(document.getElementById("openid-consent-claims")).not.toBeInTheDocument();
});

it("renders the pre-configuration option when the client allows it", async () => {
    await renderLoaded(response({ pre_configuration: true }));

    expect(document.getElementById("pre-configure")).toBeInTheDocument();
});

it("omits the pre-configuration option when the client disallows it", async () => {
    await renderLoaded();

    expect(document.getElementById("pre-configure")).not.toBeInTheDocument();
});

it("omits the reauthentication prompt when a login is not required", async () => {
    await renderLoaded();

    expect(document.getElementById("openid-consent-prompt-login")).not.toBeInTheDocument();
});

it("uses a wider layout so the request details remain readable", async () => {
    await renderLoaded();

    expect(mocks.layoutProps.current.maxWidth).toBe("sm");
});

it("accepts the consent request and redirects", async () => {
    await renderLoaded();

    await act(async () => {
        fireEvent.click(screen.getByRole("button", { name: /Accept/ }));
    });

    expect(postConsentResponseAccept).toHaveBeenCalledWith(false, "test-client", [], "flow-1", null, null);
    expect(mocks.redirect).toHaveBeenCalledWith("https://app.example.com/callback");
});

it("accepts the consent request with the selected claims", async () => {
    await renderLoaded(response({ claims: ["name", "picture"], essential_claims: ["sub"] }));

    await act(async () => {
        fireEvent.click(document.getElementById("claim-picture") as HTMLElement);
    });

    await act(async () => {
        fireEvent.click(screen.getByRole("button", { name: /Accept/ }));
    });

    expect(postConsentResponseAccept).toHaveBeenCalledWith(false, "test-client", ["name"], "flow-1", null, null);
});

it("accepts the consent request with pre-configuration when requested", async () => {
    await renderLoaded(response({ pre_configuration: true }));

    await act(async () => {
        fireEvent.click(document.getElementById("pre-configure") as HTMLElement);
    });

    await act(async () => {
        fireEvent.click(screen.getByRole("button", { name: /Accept/ }));
    });

    expect(postConsentResponseAccept).toHaveBeenCalledWith(true, "test-client", [], "flow-1", null, null);
});

it("rejects the consent request and redirects", async () => {
    await renderLoaded();

    await act(async () => {
        fireEvent.click(screen.getByRole("button", { name: /Deny/ }));
    });

    expect(postConsentResponseReject).toHaveBeenCalledWith("test-client", "flow-1", null, null);
    expect(mocks.redirect).toHaveBeenCalledWith("https://app.example.com/denied");
});

it("shows a spinner on the accepting button only", async () => {
    let release: (value: any) => void = () => {};

    vi.mocked(postConsentResponseAccept).mockReturnValue(
        new Promise((resolve) => {
            release = resolve;
        }) as any,
    );

    await renderLoaded();

    await act(async () => {
        fireEvent.click(screen.getByRole("button", { name: /Accept/ }));
    });

    expect(within(screen.getByRole("button", { name: /Accept/ })).getByTestId("spinner")).toBeInTheDocument();
    expect(within(screen.getByRole("button", { name: /Deny/ })).queryByTestId("spinner")).not.toBeInTheDocument();

    await act(async () => {
        release({ redirect_uri: "https://app.example.com/callback" });
    });
});

it("shows a spinner on the denying button only", async () => {
    let release: (value: any) => void = () => {};

    vi.mocked(postConsentResponseReject).mockReturnValue(
        new Promise((resolve) => {
            release = resolve;
        }) as any,
    );

    await renderLoaded();

    await act(async () => {
        fireEvent.click(screen.getByRole("button", { name: /Deny/ }));
    });

    expect(within(screen.getByRole("button", { name: /Deny/ })).getByTestId("spinner")).toBeInTheDocument();
    expect(within(screen.getByRole("button", { name: /Accept/ })).queryByTestId("spinner")).not.toBeInTheDocument();

    await act(async () => {
        release({ redirect_uri: "https://app.example.com/denied" });
    });
});

it("disables both decisions while a decision is in flight", async () => {
    let release: (value: any) => void = () => {};

    vi.mocked(postConsentResponseAccept).mockReturnValue(
        new Promise((resolve) => {
            release = resolve;
        }) as any,
    );

    await renderLoaded();

    await act(async () => {
        fireEvent.click(screen.getByRole("button", { name: /Accept/ }));
    });

    expect(screen.getByRole("button", { name: /Accept/ })).toBeDisabled();
    expect(screen.getByRole("button", { name: /Deny/ })).toBeDisabled();

    await act(async () => {
        release({ redirect_uri: "https://app.example.com/callback" });
    });
});

it("notifies the user when the acceptance has no redirect target", async () => {
    vi.mocked(postConsentResponseAccept).mockResolvedValue({});

    await renderLoaded();

    await act(async () => {
        fireEvent.click(screen.getByRole("button", { name: /Accept/ }));
    });

    expect(mocks.createErrorNotification).toHaveBeenCalledWith("Failed to redirect you");
});

it("notifies the user when the rejection has no redirect target", async () => {
    vi.mocked(postConsentResponseReject).mockResolvedValue({});

    await renderLoaded();

    await act(async () => {
        fireEvent.click(screen.getByRole("button", { name: /Deny/ }));
    });

    expect(mocks.createErrorNotification).toHaveBeenCalledWith("Failed to redirect you");
});

it("notifies the user when the acceptance fails", async () => {
    vi.mocked(postConsentResponseAccept).mockRejectedValue(new Error("network"));

    await renderLoaded();

    await act(async () => {
        fireEvent.click(screen.getByRole("button", { name: /Accept/ }));
    });

    expect(mocks.createErrorNotification).toHaveBeenCalledWith("An unexpected error occurred");
});

it("notifies the user when the rejection fails", async () => {
    vi.mocked(postConsentResponseReject).mockRejectedValue(new Error("network"));

    await renderLoaded();

    await act(async () => {
        fireEvent.click(screen.getByRole("button", { name: /Deny/ }));
    });

    expect(mocks.createErrorNotification).toHaveBeenCalledWith("An unexpected error occurred");
});

it("does not render the reauthentication prompt before a decision is made", async () => {
    await renderLoaded(response({ require_login: true }));

    expect(document.getElementById("openid-consent-prompt-login")).not.toBeInTheDocument();
});

it("keeps the request details expanded before a decision is made", async () => {
    await renderLoaded(response({ require_login: true }));

    expect(document.getElementById("openid-consent-scopes")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Show request details" })).not.toBeInTheDocument();
});

it("offers the acceptance without a password", async () => {
    await renderLoaded(response({ require_login: true }));

    expect(screen.getByRole("button", { name: /Accept/ })).toBeEnabled();
});

it("allows the rejection without a password", async () => {
    await renderLoaded(response({ require_login: true }));

    await act(async () => {
        fireEvent.click(screen.getByRole("button", { name: /Deny/ }));
    });

    expect(postConsentResponseReject).toHaveBeenCalled();
});

it("reveals the reauthentication prompt when the request is accepted", async () => {
    await renderLoaded(response({ require_login: true }));

    await acceptToReauthentication();

    expect(document.getElementById("openid-consent-prompt-login")).toBeInTheDocument();
    expect(screen.getByLabelText("Password")).toBeInTheDocument();
});

it("does not post the consent when the acceptance only opens the reauthentication prompt", async () => {
    await renderLoaded(response({ require_login: true }));

    await acceptToReauthentication();

    expect(postConsentResponseAccept).not.toHaveBeenCalled();
    expect(postFirstFactorReauthenticate).not.toHaveBeenCalled();
});

it("collapses the request details when the reauthentication prompt opens", async () => {
    await renderLoaded(response({ require_login: true }));

    await acceptToReauthentication();

    expect(document.getElementById("openid-consent-scopes")).not.toBeInTheDocument();
    expect(screen.getByTestId("openid-consent-client-name")).toHaveTextContent("Test Client");
});

it("allows the collapsed request details to be reopened", async () => {
    await renderLoaded(response({ require_login: true }));

    await acceptToReauthentication();

    await act(async () => {
        fireEvent.click(screen.getByRole("button", { name: "Show request details" }));
    });

    expect(document.getElementById("openid-consent-scopes")).toBeInTheDocument();
});

it("replaces the decisions with a submission and a cancellation", async () => {
    await renderLoaded(response({ require_login: true }));

    await acceptToReauthentication();

    expect(screen.getByRole("button", { name: /Submit/ })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Cancel/ })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Deny/ })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Accept/ })).not.toBeInTheDocument();
});

it("focuses the password field when the reauthentication prompt opens", async () => {
    await renderLoaded(response({ require_login: true }));

    await acceptToReauthentication();

    await waitFor(() => expect(screen.getByLabelText("Password")).toHaveFocus());
});

it("reauthenticates and then accepts when the password is submitted", async () => {
    vi.mocked(getConsentResponse)
        .mockResolvedValueOnce(response({ require_login: true }))
        .mockResolvedValueOnce(response({ require_login: false }));

    vi.mocked(postFirstFactorReauthenticate).mockResolvedValue(undefined as any);

    renderView();

    await waitFor(() => expect(screen.getByTestId("login-layout")).toBeInTheDocument());

    await acceptToReauthentication();

    await act(async () => {
        fireEvent.change(screen.getByLabelText("Password"), { target: { value: "password" } });
    });

    await act(async () => {
        fireEvent.click(screen.getByRole("button", { name: /Submit/ }));
    });

    expect(postFirstFactorReauthenticate).toHaveBeenCalledWith(
        "password",
        undefined,
        undefined,
        "flow-1",
        "openid-connect",
        null,
        null,
    );
    expect(postConsentResponseAccept).toHaveBeenCalledWith(false, "test-client", [], "flow-1", null, null);
    expect(mocks.redirect).toHaveBeenCalledWith("https://app.example.com/callback");
});

it("reports an incorrect password inline and allows another attempt", async () => {
    vi.mocked(postFirstFactorReauthenticate).mockRejectedValue(new Error("bad password"));

    await renderLoaded(response({ require_login: true }));

    await acceptToReauthentication();

    await act(async () => {
        fireEvent.change(screen.getByLabelText("Password"), { target: { value: "wrong" } });
    });

    await act(async () => {
        fireEvent.click(screen.getByRole("button", { name: /Submit/ }));
    });

    expect(screen.getByRole("alert")).toHaveTextContent("Incorrect password");
    expect(screen.getByLabelText("Password")).toHaveValue("");
    expect(screen.getByRole("button", { name: /Submit/ })).toBeEnabled();
    expect(postConsentResponseAccept).not.toHaveBeenCalled();
});

it("does not notify separately when the password is incorrect", async () => {
    vi.mocked(postFirstFactorReauthenticate).mockRejectedValue(new Error("bad password"));

    await renderLoaded(response({ require_login: true }));

    await acceptToReauthentication();

    await act(async () => {
        fireEvent.change(screen.getByLabelText("Password"), { target: { value: "wrong" } });
    });

    await act(async () => {
        fireEvent.click(screen.getByRole("button", { name: /Submit/ }));
    });

    expect(mocks.createErrorNotification).not.toHaveBeenCalled();
});

it("accepts on a second attempt after an incorrect password", async () => {
    vi.mocked(getConsentResponse)
        .mockResolvedValueOnce(response({ require_login: true }))
        .mockResolvedValueOnce(response({ require_login: false }));

    vi.mocked(postFirstFactorReauthenticate)
        .mockRejectedValueOnce(new Error("bad password"))
        .mockResolvedValueOnce(undefined as any);

    renderView();

    await waitFor(() => expect(screen.getByTestId("login-layout")).toBeInTheDocument());

    await acceptToReauthentication();

    await act(async () => {
        fireEvent.change(screen.getByLabelText("Password"), { target: { value: "wrong" } });
    });

    await act(async () => {
        fireEvent.click(screen.getByRole("button", { name: /Submit/ }));
    });

    await act(async () => {
        fireEvent.change(screen.getByLabelText("Password"), { target: { value: "password" } });
    });

    await act(async () => {
        fireEvent.click(screen.getByRole("button", { name: /Submit/ }));
    });

    expect(postConsentResponseAccept).toHaveBeenCalledWith(false, "test-client", [], "flow-1", null, null);
});

it("clears the failure once a new password is typed", async () => {
    vi.mocked(postFirstFactorReauthenticate).mockRejectedValue(new Error("bad password"));

    await renderLoaded(response({ require_login: true }));

    await acceptToReauthentication();

    await act(async () => {
        fireEvent.change(screen.getByLabelText("Password"), { target: { value: "wrong" } });
    });

    await act(async () => {
        fireEvent.click(screen.getByRole("button", { name: /Submit/ }));
    });

    await act(async () => {
        fireEvent.change(screen.getByLabelText("Password"), { target: { value: "another" } });
    });

    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
});

it("reports inline when a login is still required after reauthenticating", async () => {
    vi.mocked(getConsentResponse).mockResolvedValue(response({ require_login: true }));
    vi.mocked(postFirstFactorReauthenticate).mockResolvedValue(undefined as any);

    renderView();

    await waitFor(() => expect(screen.getByTestId("login-layout")).toBeInTheDocument());

    await acceptToReauthentication();

    await act(async () => {
        fireEvent.change(screen.getByLabelText("Password"), { target: { value: "password" } });
    });

    await act(async () => {
        fireEvent.click(screen.getByRole("button", { name: /Submit/ }));
    });

    expect(screen.getByRole("alert")).toHaveTextContent("Failed to confirm your identity");
    expect(postConsentResponseAccept).not.toHaveBeenCalled();
});

it("returns to the decision when the reauthentication is cancelled", async () => {
    await renderLoaded(response({ require_login: true }));

    await acceptToReauthentication();

    await cancelReauthentication();

    expect(screen.getByRole("button", { name: /Accept/ })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Deny/ })).toBeInTheDocument();
    expect(document.getElementById("openid-consent-prompt-login")).not.toBeInTheDocument();
    expect(document.getElementById("openid-consent-scopes")).toBeInTheDocument();
});

it("discards the password when the reauthentication is cancelled", async () => {
    await renderLoaded(response({ require_login: true }));

    await acceptToReauthentication();

    await act(async () => {
        fireEvent.change(screen.getByLabelText("Password"), { target: { value: "password" } });
    });

    await cancelReauthentication();

    await acceptToReauthentication();

    expect(screen.getByLabelText("Password")).toHaveValue("");
});

it("discards the failure when the reauthentication is cancelled", async () => {
    vi.mocked(postFirstFactorReauthenticate).mockRejectedValue(new Error("bad password"));

    await renderLoaded(response({ require_login: true }));

    await acceptToReauthentication();

    await act(async () => {
        fireEvent.change(screen.getByLabelText("Password"), { target: { value: "wrong" } });
    });

    await act(async () => {
        fireEvent.click(screen.getByRole("button", { name: /Submit/ }));
    });

    await cancelReauthentication();

    await acceptToReauthentication();

    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
});

it("does not submit the reauthentication without a password", async () => {
    await renderLoaded(response({ require_login: true }));

    await acceptToReauthentication();

    await act(async () => {
        fireEvent.click(screen.getByRole("button", { name: /Submit/ }));
    });

    expect(postFirstFactorReauthenticate).not.toHaveBeenCalled();
    expect(screen.getByLabelText("Password")).toHaveAttribute("aria-invalid", "true");
});

it("shows a spinner on the submitting button while reauthenticating", async () => {
    let release: (value: any) => void = () => {};

    vi.mocked(postFirstFactorReauthenticate).mockReturnValue(
        new Promise((resolve) => {
            release = resolve;
        }) as any,
    );

    await renderLoaded(response({ require_login: true }));

    await acceptToReauthentication();

    await act(async () => {
        fireEvent.change(screen.getByLabelText("Password"), { target: { value: "password" } });
    });

    await act(async () => {
        fireEvent.click(screen.getByRole("button", { name: /Submit/ }));
    });

    expect(within(screen.getByRole("button", { name: /Submit/ })).getByTestId("spinner")).toBeInTheDocument();
    expect(screen.getByLabelText("Password")).toBeDisabled();

    await act(async () => {
        release(undefined);
    });
});
it("submits the user code and navigates to completion when accepting a device authorization", async () => {
    mocks.flow.subflow = "device_authorization";
    mocks.userCode.current = "ABCD-1234";

    vi.mocked(postConsentResponseAccept).mockResolvedValue({ flow_id: "flow-2" });

    await renderLoaded();

    await act(async () => {
        fireEvent.click(screen.getByRole("button", { name: /Accept/ }));
    });

    expect(putDeviceCodeFlowUserCode).toHaveBeenCalledWith("flow-2", "ABCD-1234");
    expect(mocks.navigate).toHaveBeenCalledWith(
        "/consent/completion",
        false,
        false,
        false,
        completionQuery("accepted"),
    );
});

it("navigates to completion when denying a device authorization", async () => {
    mocks.flow.subflow = "device_authorization";
    mocks.userCode.current = "ABCD-1234";

    await renderLoaded();

    await act(async () => {
        fireEvent.click(screen.getByRole("button", { name: /Deny/ }));
    });

    expect(mocks.navigate).toHaveBeenCalledWith(
        "/consent/completion",
        false,
        false,
        false,
        completionQuery("rejected"),
    );
});

it("notifies the user when the device authorization acceptance has no flow id", async () => {
    mocks.flow.subflow = "device_authorization";
    mocks.userCode.current = "ABCD-1234";

    vi.mocked(postConsentResponseAccept).mockResolvedValue({});

    await renderLoaded();

    await act(async () => {
        fireEvent.click(screen.getByRole("button", { name: /Accept/ }));
    });

    expect(mocks.createErrorNotification).toHaveBeenCalledWith("Failed to submit the user code");
    expect(putDeviceCodeFlowUserCode).not.toHaveBeenCalled();
});

it("forwards the subflow when reauthenticating during a device authorization", async () => {
    mocks.flow.subflow = "device_authorization";
    mocks.userCode.current = "ABCD-1234";

    vi.mocked(getConsentResponse)
        .mockResolvedValueOnce(response({ require_login: true }))
        .mockResolvedValueOnce(response({ require_login: false }));

    vi.mocked(postFirstFactorReauthenticate).mockResolvedValue(undefined as any);
    vi.mocked(postConsentResponseAccept).mockResolvedValue({ flow_id: "flow-2" });

    renderView();

    await waitFor(() => expect(screen.getByTestId("login-layout")).toBeInTheDocument());

    await acceptToReauthentication();

    await act(async () => {
        fireEvent.change(screen.getByLabelText("Password"), { target: { value: "password" } });
    });

    await act(async () => {
        fireEvent.click(screen.getByRole("button", { name: /Submit/ }));
    });

    expect(postFirstFactorReauthenticate).toHaveBeenCalledWith(
        "password",
        undefined,
        undefined,
        "flow-1",
        "openid-connect",
        "device_authorization",
        "ABCD-1234",
    );
    expect(putDeviceCodeFlowUserCode).toHaveBeenCalledWith("flow-2", "ABCD-1234");
});

it("gives the acceptance the filled treatment and the denial the outlined one", async () => {
    await renderLoaded();

    expect(screen.getByRole("button", { name: /Accept/ })).toHaveAttribute("data-variant", "default");
    expect(screen.getByRole("button", { name: /Deny/ })).toHaveAttribute("data-variant", "outline");
});

it("gives the submission the filled treatment and the cancellation the outlined one", async () => {
    await renderLoaded(response({ require_login: true }));

    await acceptToReauthentication();

    expect(screen.getByRole("button", { name: /Submit/ })).toHaveAttribute("data-variant", "default");
    expect(screen.getByRole("button", { name: /Cancel/ })).toHaveAttribute("data-variant", "outline");
});

it("separates the account actions", async () => {
    const { container } = await renderLoaded();

    const separator = container.querySelector("[data-slot='separator']");

    expect(separator).toBeInTheDocument();
    expect(separator).toHaveAttribute("data-orientation", "vertical");
});

const passkeyUserInfo = { ...userInfo, has_webauthn: true } as any;

const passkeyAssertion = { id: "credential-id", rawId: "credential-id", response: {}, type: "public-key" } as any;

const renderPasskeyView = (info: any = passkeyUserInfo) =>
    render(<DecisionFormView state={{ authentication_level: AuthenticationLevel.OneFactor } as any} userInfo={info} />);

const mockPasskeyCeremony = () => {
    vi.mocked(getWebAuthnReauthenticateOptions).mockResolvedValue({ options: { challenge: "c" } as any, status: 200 });
    vi.mocked(getWebAuthnResult).mockResolvedValue({ response: passkeyAssertion, result: AssertionResult.Success });
    vi.mocked(postWebAuthnReauthenticateResponse).mockResolvedValue({ data: { status: "OK" }, status: 200 } as any);
};

it("offers the passkey on the reauthentication prompt when the user has one", async () => {
    vi.mocked(getPasskeyLogin).mockReturnValue(true);
    vi.mocked(getConsentResponse).mockResolvedValue(response({ require_login: true }));

    renderPasskeyView();

    await waitFor(() => expect(screen.getByTestId("login-layout")).toBeInTheDocument());

    await acceptToReauthentication();

    expect(screen.getByRole("button", { name: /Use your passkey/ })).toBeInTheDocument();
    expect(screen.getByLabelText("Password")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Submit/ })).toBeInTheDocument();
});

it("does not take focus to the password when the passkey is offered", async () => {
    vi.mocked(getPasskeyLogin).mockReturnValue(true);
    vi.mocked(getConsentResponse).mockResolvedValue(response({ require_login: true }));

    renderPasskeyView();

    await waitFor(() => expect(screen.getByTestId("login-layout")).toBeInTheDocument());

    await acceptToReauthentication();

    await new Promise((resolve) => setTimeout(resolve, 50));

    expect(screen.getByLabelText("Password")).not.toHaveFocus();
});

it("does not offer the passkey when the user has none", async () => {
    vi.mocked(getPasskeyLogin).mockReturnValue(true);
    vi.mocked(getConsentResponse).mockResolvedValue(response({ require_login: true }));

    renderPasskeyView({ ...userInfo, has_webauthn: false });

    await waitFor(() => expect(screen.getByTestId("login-layout")).toBeInTheDocument());

    await acceptToReauthentication();

    expect(screen.queryByRole("button", { name: /Use your passkey/ })).not.toBeInTheDocument();
});

it("does not offer the passkey when passkey sign-in is disabled", async () => {
    vi.mocked(getConsentResponse).mockResolvedValue(response({ require_login: true }));

    renderPasskeyView();

    await waitFor(() => expect(screen.getByTestId("login-layout")).toBeInTheDocument());

    await acceptToReauthentication();

    expect(screen.queryByRole("button", { name: /Use your passkey/ })).not.toBeInTheDocument();
});

it("reauthenticates with the passkey and then accepts", async () => {
    vi.mocked(getPasskeyLogin).mockReturnValue(true);
    vi.mocked(getConsentResponse)
        .mockResolvedValueOnce(response({ require_login: true }))
        .mockResolvedValueOnce(response({ require_login: false }));

    mockPasskeyCeremony();

    renderPasskeyView();

    await waitFor(() => expect(screen.getByTestId("login-layout")).toBeInTheDocument());

    await acceptToReauthentication();

    await act(async () => {
        fireEvent.click(screen.getByRole("button", { name: /Use your passkey/ }));
    });

    expect(getWebAuthnResult).toHaveBeenCalledWith({ challenge: "c" });
    expect(postWebAuthnReauthenticateResponse).toHaveBeenCalledWith(
        passkeyAssertion,
        undefined,
        undefined,
        "flow-1",
        "openid-connect",
        null,
        null,
    );
    expect(postFirstFactorReauthenticate).not.toHaveBeenCalled();
    expect(postConsentResponseAccept).toHaveBeenCalledWith(false, "test-client", [], "flow-1", null, null);
    expect(mocks.redirect).toHaveBeenCalledWith("https://app.example.com/callback");
});

it("reports a passkey the browser did not provide inline and allows the password", async () => {
    vi.mocked(getPasskeyLogin).mockReturnValue(true);
    vi.mocked(getConsentResponse).mockResolvedValue(response({ require_login: true }));

    mockPasskeyCeremony();
    vi.mocked(getWebAuthnResult).mockResolvedValue({ result: AssertionResult.FailureUserConsent });

    renderPasskeyView();

    await waitFor(() => expect(screen.getByTestId("login-layout")).toBeInTheDocument());

    await acceptToReauthentication();

    await act(async () => {
        fireEvent.click(screen.getByRole("button", { name: /Use your passkey/ }));
    });

    expect(postWebAuthnReauthenticateResponse).not.toHaveBeenCalled();
    expect(postConsentResponseAccept).not.toHaveBeenCalled();
    expect(screen.getByRole("alert")).toBeInTheDocument();
    expect(screen.getByLabelText("Password")).toBeEnabled();
    expect(screen.getByRole("button", { name: /Use your passkey/ })).toBeEnabled();
});

it("reports a passkey the server rejected inline", async () => {
    vi.mocked(getPasskeyLogin).mockReturnValue(true);
    vi.mocked(getConsentResponse).mockResolvedValue(response({ require_login: true }));

    mockPasskeyCeremony();
    vi.mocked(postWebAuthnReauthenticateResponse).mockRejectedValue(new Error("Request failed with status code 401"));

    renderPasskeyView();

    await waitFor(() => expect(screen.getByTestId("login-layout")).toBeInTheDocument());

    await acceptToReauthentication();

    await act(async () => {
        fireEvent.click(screen.getByRole("button", { name: /Use your passkey/ }));
    });

    expect(screen.getByRole("alert")).toHaveTextContent("The server rejected the passkey");
    expect(postConsentResponseAccept).not.toHaveBeenCalled();
    expect(mocks.createErrorNotification).not.toHaveBeenCalled();
});

it("does not accept when the passkey did not satisfy the login requirement", async () => {
    vi.mocked(getPasskeyLogin).mockReturnValue(true);
    vi.mocked(getConsentResponse).mockResolvedValue(response({ require_login: true }));

    mockPasskeyCeremony();

    renderPasskeyView();

    await waitFor(() => expect(screen.getByTestId("login-layout")).toBeInTheDocument());

    await acceptToReauthentication();

    await act(async () => {
        fireEvent.click(screen.getByRole("button", { name: /Use your passkey/ }));
    });

    expect(screen.getByRole("alert")).toHaveTextContent("Failed to confirm your identity");
    expect(postConsentResponseAccept).not.toHaveBeenCalled();
});

// jsdom does not implement HTML implicit submission, so this follows the spec's algorithm: Enter in a text field
// submits the form through its default button (the first submit button in tree order) unless the keydown was
// cancelled.
const pressEnterIn = (input: HTMLElement) => {
    const notCancelled = fireEvent.keyDown(input, { code: "Enter", key: "Enter" });

    if (!notCancelled) return;

    const form = (input as HTMLInputElement).form;
    const defaultButton = form?.querySelector<HTMLButtonElement>('button[type="submit"], input[type="submit"]');

    defaultButton?.click();
};

it("submits the password, not the passkey, when Enter is pressed in the password field", async () => {
    vi.mocked(getPasskeyLogin).mockReturnValue(true);
    vi.mocked(getConsentResponse)
        .mockResolvedValueOnce(response({ require_login: true }))
        .mockResolvedValueOnce(response({ require_login: false }));

    vi.mocked(postFirstFactorReauthenticate).mockResolvedValue(undefined as any);
    mockPasskeyCeremony();

    renderPasskeyView();

    await waitFor(() => expect(screen.getByTestId("login-layout")).toBeInTheDocument());

    await acceptToReauthentication();

    await act(async () => {
        fireEvent.change(screen.getByLabelText("Password"), { target: { value: "password" } });
    });

    await act(async () => {
        pressEnterIn(screen.getByLabelText("Password"));
    });

    await waitFor(() =>
        expect(postFirstFactorReauthenticate).toHaveBeenCalledWith(
            "password",
            undefined,
            undefined,
            "flow-1",
            "openid-connect",
            null,
            null,
        ),
    );
    expect(getWebAuthnReauthenticateOptions).not.toHaveBeenCalled();
});

describe("an implicit client asking for a fresh login", () => {
    const implicitReask = (overrides: Partial<any> = {}) =>
        response({ implicit_consent: true, require_login: true, ...overrides });

    it("starts the passkey ceremony on load without a click and without the decision", async () => {
        vi.mocked(getPasskeyLogin).mockReturnValue(true);
        vi.mocked(getConsentResponse)
            .mockResolvedValueOnce(implicitReask())
            .mockResolvedValueOnce(implicitReask({ require_login: false }));

        mockPasskeyCeremony();

        let resolveAssertion: (value: any) => void = () => {};

        vi.mocked(getWebAuthnResult).mockReturnValue(new Promise((resolve) => (resolveAssertion = resolve)));

        renderPasskeyView();

        await waitFor(() => expect(getWebAuthnResult).toHaveBeenCalledWith({ challenge: "c" }));

        expect(mocks.layoutProps.current.title).toBe("Test Client");
        expect(screen.getByTestId("spinner")).toBeInTheDocument();
        expect(screen.queryByText("Confirm with your passkey")).not.toBeInTheDocument();
        expect(screen.queryByRole("button", { name: /Accept/ })).not.toBeInTheDocument();
        expect(screen.queryByRole("button", { name: /Deny/ })).not.toBeInTheDocument();
        expect(screen.queryByLabelText("Password")).not.toBeInTheDocument();
        expect(screen.queryByRole("button", { name: /Use your passkey/ })).not.toBeInTheDocument();

        await act(async () => {
            resolveAssertion({ response: passkeyAssertion, result: AssertionResult.Success });
        });

        await waitFor(() => expect(mocks.redirect).toHaveBeenCalledWith("https://app.example.com/callback"));

        expect(postWebAuthnReauthenticateResponse).toHaveBeenCalledWith(
            passkeyAssertion,
            undefined,
            undefined,
            "flow-1",
            "openid-connect",
            null,
            null,
        );
        expect(postFirstFactorReauthenticate).not.toHaveBeenCalled();
        expect(postConsentResponseAccept).toHaveBeenCalledWith(false, "test-client", [], "flow-1", null, null);
        expect(screen.queryByRole("button", { name: /Accept/ })).not.toBeInTheDocument();
        expect(screen.queryByLabelText("Password")).not.toBeInTheDocument();
    });

    const openPassword = async () => {
        const link = await screen.findByRole("button", { name: "Use a password instead" });

        await act(async () => {
            fireEvent.click(link);
        });
    };

    it("asks for the passkey only once the page has the focus, as Safari refuses it silently before", async () => {
        const hasFocus = vi.spyOn(document, "hasFocus").mockReturnValue(false);

        vi.mocked(getPasskeyLogin).mockReturnValue(true);
        vi.mocked(getConsentResponse)
            .mockResolvedValueOnce(implicitReask())
            .mockResolvedValueOnce(implicitReask({ require_login: false }));
        mockPasskeyCeremony();

        renderPasskeyView();

        await screen.findByTestId("spinner");
        await new Promise((resolve) => setTimeout(resolve, 250));
        expect(getWebAuthnResult).not.toHaveBeenCalled();

        hasFocus.mockReturnValue(true);
        await waitFor(() => expect(mocks.redirect).toHaveBeenCalledWith("https://app.example.com/callback"));
        expect(getWebAuthnResult).toHaveBeenCalledTimes(1);
        hasFocus.mockRestore();
    });

    it("falls back to the passkey button and a password link only, without retrying, when the browser refuses", async () => {
        vi.mocked(getPasskeyLogin).mockReturnValue(true);
        vi.mocked(getConsentResponse).mockResolvedValue(implicitReask());

        mockPasskeyCeremony();
        vi.mocked(getWebAuthnResult).mockResolvedValue({ result: AssertionResult.FailureUserConsent });

        renderPasskeyView();

        await screen.findByRole("button", { name: /Use your passkey/ });

        expect(screen.getAllByRole("button").map((button) => button.textContent)).toEqual([
            "Use your passkey",
            "Use a password instead",
        ]);
        expect(screen.queryByLabelText("Password")).not.toBeInTheDocument();
        expect(screen.queryByRole("alert")).not.toBeInTheDocument();
        expect(screen.queryByText("test-client")).not.toBeInTheDocument();
        expect(mocks.layoutProps.current.title).toBe("Test Client");
        expect(mocks.layoutProps.current.subtitle).toBeUndefined();
        expect(screen.queryByText("Confirm with your passkey")).not.toBeInTheDocument();

        await new Promise((resolve) => setTimeout(resolve, 50));

        expect(getWebAuthnResult).toHaveBeenCalledTimes(1);
        expect(postWebAuthnReauthenticateResponse).not.toHaveBeenCalled();
        expect(postConsentResponseAccept).not.toHaveBeenCalled();
    });

    it("opens the password from the fallback, focuses it and accepts with it", async () => {
        vi.mocked(getPasskeyLogin).mockReturnValue(true);
        vi.mocked(getConsentResponse)
            .mockResolvedValueOnce(implicitReask())
            .mockResolvedValueOnce(implicitReask({ require_login: false }));

        mockPasskeyCeremony();
        vi.mocked(getWebAuthnResult).mockResolvedValue({ result: AssertionResult.FailureUserConsent });
        vi.mocked(postFirstFactorReauthenticate).mockResolvedValue({} as any);

        renderPasskeyView();

        await openPassword();

        // Only what is being opened, the password and one button.
        expect(mocks.layoutProps.current.title).toBe("Test Client");
        expect(mocks.layoutProps.current.subtitle).toBeUndefined();
        expect(screen.getAllByRole("button").map((b) => b.getAttribute("aria-label") ?? b.textContent)).toEqual([
            "Toggle password visibility",
            "Sign in",
        ]);
        expect(screen.queryByText("test-client")).not.toBeInTheDocument();

        const password = screen.getByLabelText("Password");

        await waitFor(() => expect(password).toHaveFocus());

        fireEvent.change(password, { target: { value: "secret" } });

        await act(async () => {
            fireEvent.click(screen.getByRole("button", { name: "Sign in" }));
        });

        await waitFor(() => expect(mocks.redirect).toHaveBeenCalledWith("https://app.example.com/callback"));

        expect(postFirstFactorReauthenticate).toHaveBeenCalledTimes(1);
        expect(getWebAuthnResult).toHaveBeenCalledTimes(1);
    });

    it("stays quiet when the passkey is cancelled again by hand", async () => {
        vi.mocked(getPasskeyLogin).mockReturnValue(true);
        vi.mocked(getConsentResponse).mockResolvedValue(implicitReask());

        mockPasskeyCeremony();
        vi.mocked(getWebAuthnResult).mockResolvedValue({ result: AssertionResult.FailureUserConsent });

        renderPasskeyView();

        const button = await screen.findByRole("button", { name: /Use your passkey/ });

        await act(async () => {
            fireEvent.click(button);
        });

        expect(getWebAuthnResult).toHaveBeenCalledTimes(2);
        expect(screen.queryByRole("alert")).not.toBeInTheDocument();
        expect(screen.getByRole("button", { name: /Use your passkey/ })).toBeEnabled();
    });

    it("still shows a ceremony failure that is not a cancellation", async () => {
        vi.mocked(getPasskeyLogin).mockReturnValue(true);
        vi.mocked(getConsentResponse).mockResolvedValue(implicitReask());

        mockPasskeyCeremony();
        vi.mocked(getWebAuthnResult).mockResolvedValue({ result: AssertionResult.FailureUnknownSecurity });

        renderPasskeyView();

        await screen.findByRole("button", { name: /Use your passkey/ });

        expect(screen.getByRole("alert")).not.toBeEmptyDOMElement();
    });

    it("falls back to the passkey button and the password link when the ceremony throws", async () => {
        vi.mocked(getPasskeyLogin).mockReturnValue(true);
        vi.mocked(getConsentResponse).mockResolvedValue(implicitReask());

        mockPasskeyCeremony();
        vi.mocked(getWebAuthnResult).mockRejectedValue(new Error("NotAllowedError"));

        renderPasskeyView();

        await screen.findByRole("button", { name: /Use your passkey/ });

        expect(screen.getByRole("button", { name: "Use a password instead" })).toBeEnabled();
        expect(screen.queryByRole("button", { name: /Accept/ })).not.toBeInTheDocument();

        await new Promise((resolve) => setTimeout(resolve, 50));

        expect(getWebAuthnResult).toHaveBeenCalledTimes(1);
        expect(postConsentResponseAccept).not.toHaveBeenCalled();
    });

    it("lets the user retry the passkey by hand from the fallback", async () => {
        vi.mocked(getPasskeyLogin).mockReturnValue(true);
        vi.mocked(getConsentResponse)
            .mockResolvedValueOnce(implicitReask())
            .mockResolvedValueOnce(implicitReask({ require_login: false }));

        mockPasskeyCeremony();
        vi.mocked(getWebAuthnResult).mockResolvedValueOnce({ result: AssertionResult.FailureUserConsent });

        renderPasskeyView();

        const button = await screen.findByRole("button", { name: /Use your passkey/ });

        await act(async () => {
            fireEvent.click(button);
        });

        expect(getWebAuthnResult).toHaveBeenCalledTimes(2);
        expect(postConsentResponseAccept).toHaveBeenCalledWith(false, "test-client", [], "flow-1", null, null);
        expect(mocks.redirect).toHaveBeenCalledWith("https://app.example.com/callback");
    });

    it("shows the decision for an explicit client", async () => {
        vi.mocked(getPasskeyLogin).mockReturnValue(true);
        vi.mocked(getConsentResponse).mockResolvedValue(implicitReask({ implicit_consent: false }));

        mockPasskeyCeremony();

        renderPasskeyView();

        await screen.findByRole("button", { name: /Accept/ });

        await new Promise((resolve) => setTimeout(resolve, 50));

        expect(screen.getByRole("button", { name: /Deny/ })).toBeInTheDocument();
        expect(screen.queryByLabelText("Password")).not.toBeInTheDocument();
        expect(getWebAuthnReauthenticateOptions).not.toHaveBeenCalled();
        expect(getWebAuthnResult).not.toHaveBeenCalled();
    });

    it("shows the decision when no fresh login is required", async () => {
        vi.mocked(getPasskeyLogin).mockReturnValue(true);
        vi.mocked(getConsentResponse).mockResolvedValue(implicitReask({ require_login: false }));

        mockPasskeyCeremony();

        renderPasskeyView();

        await screen.findByRole("button", { name: /Accept/ });

        await new Promise((resolve) => setTimeout(resolve, 50));

        expect(getWebAuthnReauthenticateOptions).not.toHaveBeenCalled();
        expect(getWebAuthnResult).not.toHaveBeenCalled();
    });

    it("asks an implicit client's user for the password at once when no passkey is offered", async () => {
        vi.mocked(getConsentResponse).mockResolvedValue(implicitReask());

        mockPasskeyCeremony();

        renderPasskeyView({ ...userInfo, has_webauthn: false });

        const password = await screen.findByLabelText("Password");

        await waitFor(() => expect(password).toHaveFocus());
        expect(screen.queryByRole("button", { name: /Accept/ })).not.toBeInTheDocument();
        expect(screen.queryByRole("button", { name: "Use a password instead" })).not.toBeInTheDocument();
        expect(mocks.layoutProps.current.title).toBe("Test Client");

        await new Promise((resolve) => setTimeout(resolve, 50));

        expect(getWebAuthnReauthenticateOptions).not.toHaveBeenCalled();
        expect(getWebAuthnResult).not.toHaveBeenCalled();

        expect(screen.queryByRole("button", { name: /Use your passkey/ })).not.toBeInTheDocument();
    });

    it("falls back without accepting when the login is still required after the passkey", async () => {
        vi.mocked(getPasskeyLogin).mockReturnValue(true);
        vi.mocked(getConsentResponse).mockResolvedValue(implicitReask());

        mockPasskeyCeremony();

        renderPasskeyView();

        await screen.findByRole("button", { name: /Use your passkey/ });

        expect(postWebAuthnReauthenticateResponse).toHaveBeenCalledTimes(1);
        expect(getConsentResponse).toHaveBeenCalledTimes(2);
        expect(postConsentResponseAccept).not.toHaveBeenCalled();
        expect(screen.getByRole("alert")).toHaveTextContent("Failed to confirm your identity");
        expect(screen.queryByRole("button", { name: /Accept/ })).not.toBeInTheDocument();

        await openPassword();

        expect(screen.getByLabelText("Password")).toBeEnabled();
        expect(screen.getAllByRole("alert")).toHaveLength(1);

        await new Promise((resolve) => setTimeout(resolve, 50));

        expect(getWebAuthnResult).toHaveBeenCalledTimes(1);
    });

    it("reports a failure when the acceptance throws after the passkey", async () => {
        vi.mocked(getPasskeyLogin).mockReturnValue(true);
        vi.mocked(getConsentResponse)
            .mockResolvedValueOnce(implicitReask())
            .mockResolvedValueOnce(implicitReask({ require_login: false }));
        vi.mocked(postConsentResponseAccept).mockRejectedValue(new Error("network"));

        mockPasskeyCeremony();

        renderPasskeyView();

        await screen.findByRole("button", { name: /Use your passkey/ });

        expect(screen.getByRole("alert")).toHaveTextContent("An unexpected error occurred");
        expect(mocks.redirect).not.toHaveBeenCalled();
    });

    it("reports a wrong password in the fallback without accepting, and names an undescribed client by its id", async () => {
        vi.mocked(getPasskeyLogin).mockReturnValue(true);
        vi.mocked(getConsentResponse).mockResolvedValue(implicitReask({ client_description: "" }));

        mockPasskeyCeremony();
        vi.mocked(getWebAuthnResult).mockResolvedValue({ result: AssertionResult.FailureUserConsent });
        vi.mocked(postFirstFactorReauthenticate).mockRejectedValue(new Error("401"));

        renderPasskeyView();

        await openPassword();

        expect(mocks.layoutProps.current.title).toBe("test-client");

        fireEvent.change(screen.getByLabelText("Password"), { target: { value: "wrong" } });

        await act(async () => {
            fireEvent.click(screen.getByRole("button", { name: "Sign in" }));
        });

        expect(await screen.findByRole("alert")).toHaveTextContent("Incorrect password for Test User");
        expect(screen.getByLabelText("Password")).toHaveValue("");
        expect(postConsentResponseAccept).not.toHaveBeenCalled();
    });
});
