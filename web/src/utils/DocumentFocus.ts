// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

const PollInterval = 50;

// Resolves true once the document has the focus, or false when it still has not after the timeout. It polls: a page
// opened while its browser is still coming to the front gets the focus without a dependable event.
export function waitForDocumentFocus(timeout: number): Promise<boolean> {
    if (document.hasFocus()) return Promise.resolve(true);

    return new Promise((resolve) => {
        const deadline = Date.now() + timeout;
        const interval = setInterval(() => {
            const focused = document.hasFocus();

            if (!focused && Date.now() < deadline) return;

            clearInterval(interval);
            resolve(focused);
        }, PollInterval);
    });
}
