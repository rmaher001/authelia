// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

import { waitForDocumentFocus } from "@utils/DocumentFocus";

beforeEach(() => {
    vi.useFakeTimers();
});

afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
});

it("resolves at once when the document has the focus", async () => {
    vi.spyOn(document, "hasFocus").mockReturnValue(true);

    await expect(waitForDocumentFocus(3000)).resolves.toBe(true);
    expect(vi.getTimerCount()).toBe(0);
});

it("waits for the focus, with or without an event for it", async () => {
    const hasFocus = vi.spyOn(document, "hasFocus").mockReturnValue(false);
    const done = vi.fn();

    waitForDocumentFocus(3000).then(done);
    await vi.advanceTimersByTimeAsync(1000);
    expect(done).not.toHaveBeenCalled();

    hasFocus.mockReturnValue(true);
    await vi.advanceTimersByTimeAsync(100);
    expect(done).toHaveBeenCalledWith(true);
    expect(vi.getTimerCount()).toBe(0);
});

it("answers false at the first look when it may not wait", async () => {
    vi.spyOn(document, "hasFocus").mockReturnValue(false);
    const done = vi.fn();

    waitForDocumentFocus(0).then(done);
    await vi.advanceTimersByTimeAsync(100);
    expect(done).toHaveBeenCalledWith(false);
});

it("gives up after the timeout", async () => {
    vi.spyOn(document, "hasFocus").mockReturnValue(false);
    const done = vi.fn();

    waitForDocumentFocus(3000).then(done);
    await vi.advanceTimersByTimeAsync(3100);
    expect(done).toHaveBeenCalledWith(false);
    expect(vi.getTimerCount()).toBe(0);
});
