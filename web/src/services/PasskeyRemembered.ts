// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

// A page cannot ask the browser whether a passkey exists before the user acts, so the login form remembers, in this
// browser only, that a passkey sign-in has succeeded here before and then offers the passkey first. Storage that is
// unavailable (private windows, blocked site data) simply means the usual order.
export const PasskeySignInKey = "authelia.passkey-sign-in";

export function isPasskeyRemembered(): boolean {
    try {
        return localStorage.getItem(PasskeySignInKey) === "1";
    } catch {
        return false;
    }
}

export function rememberPasskey() {
    try {
        localStorage.setItem(PasskeySignInKey, "1");
    } catch {
        // Nothing to do: the next visit shows the usual order.
    }
}
