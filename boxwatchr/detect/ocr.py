"""Text in images of image-only mail (opt-in: config ocr_enabled, and the
tesseract binary installed). The text counts as a hit when it contains a
keyword of the extortion or advance-fee presets."""

import io
import shutil
import subprocess

from boxwatchr.detect.common import MAX_PIXELS, enabled, warn_once

KEYWORD_PRESETS = ("extortion", "advance-fee-419")
TIMEOUT = 20
MAX_IMAGES = 3
MAX_BYTES = 5 * 1024 * 1024
_TEXT_LIMIT = 50  # below this much body text a mail counts as image-only
_HIT_LIMIT = 1000
# The presets catch a Bitcoin address with an rspamd symbol, which cannot see into images.
_EXTRA_KEYWORDS = ("bitcoin",)


def keywords():
    """The subject keyword lists of the scam presets, lower case."""
    from boxwatchr import presets
    found = set(_EXTRA_KEYWORDS)
    for preset in presets.BUILT_IN_PRESETS:
        if preset["id"] not in KEYWORD_PRESETS:
            continue
        for rule in preset["rules"]:
            for condition in rule["conditions"]:
                if condition["field"] == "subject" and condition["operator"] == "contains_any":
                    found.update(k.strip().lower() for k in condition["value"].split("|") if k.strip())
    return sorted(found)


def _too_large(payload):
    """True for an image over MAX_PIXELS or one that does not open."""
    from PIL import Image
    try:
        with Image.open(io.BytesIO(payload)) as image:
            return image.width * image.height > MAX_PIXELS
    except Exception:
        return True


def image_text(payload):
    """tesseract's text for one image, "" on any failure."""
    binary = shutil.which("tesseract")
    if not binary or _too_large(payload):
        return ""
    try:
        done = subprocess.run([binary, "stdin", "stdout"], input=payload, capture_output=True, timeout=TIMEOUT,
                              check=False)
    except (OSError, subprocess.SubprocessError) as e:
        warn_once("tesseract", "OCR failed: %s", e)
        return ""
    if done.returncode != 0:
        warn_once("tesseract", "OCR failed: %s", done.stderr.decode("utf-8", errors="replace").strip()[:200])
        return ""
    return done.stdout.decode("utf-8", errors="replace")


def text_hit(text):
    lowered = " ".join(text.lower().split())
    return " ".join(text.split())[:_HIT_LIMIT] if any(k in lowered for k in keywords()) else ""


def enrich(ctx, mail):
    if len(mail.text.strip()) >= _TEXT_LIMIT:
        return {}
    images = [p.payload for p in mail.parts
              if p.content_type.startswith("image/") and 0 < len(p.payload) <= MAX_BYTES][:MAX_IMAGES]
    if not images or not enabled("ocr_enabled") or not shutil.which("tesseract"):
        return {}
    text = "\n".join(image_text(payload) for payload in images)
    return {"ocr_text_hit": text_hit(text)}
