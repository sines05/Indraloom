"""Disposable worker; the parent enforces a whole-run timeout."""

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


_AUDIT = """(tokens) => {
    const issues = [];
    const html = document.documentElement;
    if (!document.title.trim()) issues.push('Missing title');
    if (!html.lang.trim()) issues.push('Missing document language');
    if (!document.querySelector('h1')) issues.push('Missing h1');
    const overflow = html.scrollWidth - html.clientWidth;
    if (overflow > 0) issues.push(`Horizontal overflow (+${overflow}px)`);
    const missingAlt = document.querySelectorAll('img:not([alt])').length;
    if (missingAlt) issues.push(`${missingAlt} images without alt`);
    const broken = [...document.images].filter(img => img.complete && !img.naturalWidth);
    if (broken.length) issues.push(`${broken.length} broken images`);
    const posTab = document.querySelectorAll('[tabindex]').length
        ? [...document.querySelectorAll('[tabindex]')].filter(el => {
            const v = parseInt(el.getAttribute('tabindex') || '0', 10);
            return Number.isFinite(v) && v > 0;
        }).length : 0;
    if (posTab) issues.push(`${posTab} elements with positive tabindex`);

    const isVisible = el => {
        const st = getComputedStyle(el);
        if (st.display === 'none' || st.visibility === 'hidden' || parseFloat(st.opacity) === 0) return false;
        const r = el.getBoundingClientRect();
        return r.width > 1 && r.height > 1;
    };

    const interactive = [...document.querySelectorAll('button,a[href],input,select,textarea,[role="button"]')]
        .filter(isVisible)
        .map(el => ({ el, rect: el.getBoundingClientRect(), label: el.id ? '#' + el.id : el.tagName.toLowerCase() }));
    let overlaps = 0;
    for (let i = 0; i < interactive.length && overlaps < 5; i++) {
        for (let j = i + 1; j < interactive.length && overlaps < 5; j++) {
            const a = interactive[i], b = interactive[j];
            if (a.el.contains(b.el) || b.el.contains(a.el)) continue;
            const ix = Math.max(0, Math.min(a.rect.right, b.rect.right) - Math.max(a.rect.left, b.rect.left));
            const iy = Math.max(0, Math.min(a.rect.bottom, b.rect.bottom) - Math.max(a.rect.top, b.rect.top));
            if (ix > 2 && iy > 2) {
                issues.push(`Interactive overlap: ${a.label} overlaps ${b.label}`);
                overlaps++;
            }
        }
    }

    const parseRgba = str => {
        const m = str && str.match(/rgba?\\((\\d+),\\s*(\\d+),\\s*(\\d+)(?:,\\s*([\\d.]+))?\\)/);
        if (!m) return null;
        return [Number(m[1]), Number(m[2]), Number(m[3]), m[4] === undefined ? 1 : Number(m[4])];
    };
    const composite = (fg, bg) => {
        const a = fg[3];
        return [
            fg[0] * a + bg[0] * (1 - a),
            fg[1] * a + bg[1] * (1 - a),
            fg[2] * a + bg[2] * (1 - a),
            1,
        ];
    };
    const resolveBg = el => {
        const chain = [];
        for (let cur = el; cur; cur = cur.parentElement) {
            const st = getComputedStyle(cur);
            if (st.backgroundImage && st.backgroundImage !== 'none') return null;
            const c = parseRgba(st.backgroundColor);
            if (c && c[3] > 0) chain.push(c);
        }
        let bg = [255, 255, 255, 1];
        for (let i = chain.length - 1; i >= 0; i--) bg = composite(chain[i], bg);
        return bg;
    };
    const luminance = rgb => {
        const ch = rgb.slice(0, 3).map(v => {
            const s = v / 255;
            return s <= 0.03928 ? s / 12.92 : Math.pow((s + 0.055) / 1.055, 2.4);
        });
        return 0.2126 * ch[0] + 0.7152 * ch[1] + 0.0722 * ch[2];
    };
    let contrastFails = 0;
    for (const el of document.querySelectorAll('h1,h2,h3,h4,p,a,button,label,li,span,td,th')) {
        if (contrastFails >= 5 || !isVisible(el)) continue;
        const hasText = [...el.childNodes].some(n => n.nodeType === 3 && n.textContent.trim().length > 0);
        if (!hasText) continue;
        const st = getComputedStyle(el);
        const fg = parseRgba(st.color);
        const bg = resolveBg(el);
        if (!fg || !bg) continue;
        const l1 = luminance(composite(fg, bg));
        const l2 = luminance(bg);
        const ratio = (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
        const px = parseFloat(st.fontSize) || 16;
        const bold = (parseInt(st.fontWeight, 10) || 400) >= 700;
        const threshold = (px >= 24 || (px >= 18.66 && bold)) ? 3.0 : 4.5;
        if (ratio < threshold) {
            const tag = el.id ? '#' + el.id : el.tagName.toLowerCase();
            issues.push(`Low contrast (${ratio.toFixed(2)} < ${threshold}) on ${tag}`);
            contrastFails++;
        }
    }

    if (tokens && typeof tokens === 'object') {
        const rootStyle = getComputedStyle(html);
        if (Array.isArray(tokens.required_css_vars)) {
            for (const name of tokens.required_css_vars) {
                if (!rootStyle.getPropertyValue(name).trim()) {
                    issues.push(`Missing CSS variable: ${name}`);
                }
            }
        }
        if (typeof tokens.min_font_px === 'number') {
            for (const el of document.querySelectorAll('body,p,li,a,button,input,label')) {
                if (!isVisible(el)) continue;
                const px = parseFloat(getComputedStyle(el).fontSize);
                if (Number.isFinite(px) && px < tokens.min_font_px) {
                    issues.push(`Font size ${px.toFixed(1)}px below token min ${tokens.min_font_px}px`);
                    break;
                }
            }
        }
        if (Array.isArray(tokens.allowed_fonts) && tokens.allowed_fonts.length) {
            const bodyFont = getComputedStyle(document.body).fontFamily.toLowerCase();
            if (!tokens.allowed_fonts.some(f => bodyFont.includes(String(f).toLowerCase()))) {
                issues.push(`Body font '${bodyFont}' not in allowed_fonts`);
            }
        }
    }
    return issues;
}"""


def capture(url, output, height, widths, tokens=None):
    from playwright.sync_api import sync_playwright

    views = []
    with sync_playwright() as playwright:
        browser = _launch_browser(playwright)
        for width in widths:
            page = browser.new_page(
                viewport={"width": width, "height": height}, offline=True, reduced_motion="reduce"
            )
            runtime_errors = []
            page.on("pageerror", lambda err, errors=runtime_errors: errors.append(f"Page error: {err}"))
            page.on(
                "console",
                lambda msg, errors=runtime_errors: (
                    errors.append(f"Console error: {msg.text}") if msg.type == "error" else None
                ),
            )
            page.goto(url)
            page.evaluate("document.fonts.ready.then(() => true)")
            name = f"viewport-{width}.png"
            page.screenshot(path=output / name, animations="disabled")
            issues = runtime_errors + page.evaluate(_AUDIT, tokens)
            for role in ("button", "link", "textbox"):
                unnamed = page.get_by_role(role, name="", exact=True).count()
                if unnamed:
                    issues.append(f"{unnamed} unnamed {role} controls")
            views.append(dict(width=width, height=height, screenshot=name, issues=issues))
            page.close()
        browser.close()
    (output / "views.json").write_text(json.dumps(views), encoding="utf-8")


if __name__ == "__main__":
    try:
        args = sys.argv[1:]
        tokens = None
        if args and args[0] == "--tokens-stdin":
            args = args[1:]
            tokens = json.load(sys.stdin)
        capture(args[0], Path(args[1]), int(args[2]), map(int, args[3:]), tokens=tokens)
    except Exception as error:
        sys.exit(f"Chromium smoke check failed: {error}")
