"""Isolated Playwright worker. Emit one report only after every viewport finishes."""

import json
import os
from pathlib import Path
import shutil
import sys


def _launch_browser(pw):
    custom = os.environ.get("INDRALOOM_CHROMIUM")
    if custom and Path(custom).is_file():
        return pw.chromium.launch(executable_path=custom)
    try:
        return pw.chromium.launch()
    except Exception:
        for candidate in (
            shutil.which("google-chrome"),
            shutil.which("chromium"),
            shutil.which("chromium-browser"),
        ):
            if candidate and Path(candidate).is_file():
                return pw.chromium.launch(executable_path=candidate)
        raise


_ACCESSIBLE_NAME_JS = """el => {
    const aria = el.getAttribute('aria-label');
    if (aria && aria.trim()) return aria.trim();
    const lby = el.getAttribute('aria-labelledby');
    if (lby) {
        const txt = lby.split(/\\s+/).map(id => document.getElementById(id)?.textContent || '').join(' ').trim();
        if (txt) return txt;
    }
    if (el.id) {
        const lbl = document.querySelector(`label[for="${CSS.escape(el.id)}"]`);
        if (lbl && lbl.textContent.trim()) return lbl.textContent.trim();
    }
    const parentLbl = el.closest('label');
    if (parentLbl && parentLbl.textContent.trim()) return parentLbl.textContent.trim();
    return (el.textContent || el.getAttribute('placeholder') || el.getAttribute('alt') || '').trim();
}"""


def perform(page, step, expect):
    action = step["action"]
    target = page.locator(step["selector"]) if "selector" in step else page.keyboard
    if action == "press":
        target.press(step["key"])
    elif action == "click":
        target.click()
    elif action == "fill":
        target.fill(step["value"])
    elif action == "expect_visible":
        expect(target).to_be_visible()
    elif action == "expect_hidden":
        expect(target).to_be_hidden()
    elif action == "expect_focus":
        expect(target).to_be_focused()
    elif action == "expect_value":
        expect(target).to_have_value(step["value"])
    elif action == "expect_text":
        expect(target).to_have_text(step["value"])
    elif action == "expect_no_overflow":
        overflow = page.evaluate(
            "document.documentElement.scrollWidth - document.documentElement.clientWidth"
        )
        if overflow > 0:
            raise AssertionError(f"Horizontal overflow (+{overflow}px)")
    elif action == "expect_accessible_name":
        actual = target.evaluate(_ACCESSIBLE_NAME_JS)
        if actual != step["value"]:
            raise AssertionError(f"Expected accessible name {step['value']!r}, got {actual!r}")
    else:
        raise ValueError(action)


def run(url, out, widths, steps, audit=False):
    from playwright.sync_api import Error, expect, sync_playwright

    views = []
    with sync_playwright() as pw:
        browser = _launch_browser(pw)
        for width in widths:
            page = browser.new_page(
                viewport={"width": width, "height": 800},
                offline=True,
                service_workers="block",
                reduced_motion="reduce",
            )
            runtime_errors = []
            if audit:
                page.on("pageerror", lambda err, errs=runtime_errors: errs.append(f"Page error: {err}"))
                page.on(
                    "console",
                    lambda msg, errs=runtime_errors: (
                        errs.append(f"Console error: {msg.text}") if msg.type == "error" else None
                    ),
                )
            page.set_default_timeout(5000)
            page.goto(url)
            view = dict(width=width, screenshot=f"journey-{width}.png")
            for index, step in enumerate(steps, 1):
                view.update(step=index, action=step["action"])
                try:
                    perform(page, step, expect)
                except (AssertionError, Error) as exc:
                    view["error"] = str(exc)[:1500] or type(exc).__name__
                    break
            if audit and "error" not in view:
                if runtime_errors:
                    view["error"] = runtime_errors[0][:1500]
                else:
                    overflow = page.evaluate(
                        "document.documentElement.scrollWidth - document.documentElement.clientWidth"
                    )
                    if overflow > 0:
                        view["error"] = f"Horizontal overflow (+{overflow}px)"
            page.screenshot(path=out / view["screenshot"], animations="disabled")
            views.append(view)
            page.close()
        browser.close()
    return views


if __name__ == "__main__":
    try:
        print(json.dumps(run(sys.argv[1], Path(sys.argv[2]), *json.load(sys.stdin))))
    except Exception as exc:
        sys.exit(f"Chromium journey failed: {exc}")
