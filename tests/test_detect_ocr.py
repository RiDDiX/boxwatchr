import base64
import io
import subprocess
import unittest

import support
from boxwatchr import database
from boxwatchr.detect import ocr
from boxwatchr.detect.common import Mail
from PIL import Image


def png(width=4, height=4):
    buf = io.BytesIO()
    Image.new("L", (width, height)).save(buf, "PNG")
    return buf.getvalue()


PNG = png()
IMAGE_ONLY = (b"Subject: hi\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n"
              b"--B\r\nContent-Type: text/plain\r\n\r\n \r\n"
              b"--B\r\nContent-Type: image/png\r\nContent-Transfer-Encoding: base64\r\n\r\n"
              + base64.b64encode(PNG) + b"\r\n--B--\r\n")


class OcrTests(unittest.TestCase):
    def setUp(self):
        support.fresh_db()
        self._orig = (ocr.shutil.which, ocr.subprocess.run)
        self.runs = []
        ocr.shutil.which = lambda name: "/usr/bin/tesseract"

        def run(args, **kwargs):
            self.runs.append((args, kwargs["input"]))
            return subprocess.CompletedProcess(args, 0, stdout=self.output, stderr=b"")
        ocr.subprocess.run = run
        self.output = b"Pay 0.1 Bitcoin or I send the video of you to all your contacts"

    def tearDown(self):
        ocr.shutil.which, ocr.subprocess.run = self._orig
        support.drain_logs()

    def test_keywords_come_from_the_presets(self):
        words = ocr.keywords()
        self.assertIn("video of you", words)
        self.assertIn("next of kin", words)
        self.assertIn("bitcoin", words)

    def test_text_hit(self):
        self.assertEqual(ocr.text_hit("Hello\n  NEXT OF\nKIN   inheritance"), "Hello NEXT OF KIN inheritance")
        self.assertEqual(ocr.text_hit("Team lunch on Friday"), "")

    def test_enrich_is_opt_in(self):
        self.assertEqual(ocr.enrich({}, Mail({"raw_message": IMAGE_ONLY})), {})
        self.assertEqual(self.runs, [])

    def test_enrich_reads_image_only_mail(self):
        database.set_config("ocr_enabled", "true")
        result = ocr.enrich({}, Mail({"raw_message": IMAGE_ONLY}))
        self.assertTrue(result["ocr_text_hit"].startswith("Pay 0.1 Bitcoin"))
        self.assertEqual(self.runs[0][0][1:], ["stdin", "stdout"])
        self.assertTrue(self.runs[0][1].startswith(b"\x89PNG"))
        self.output = b"Quarterly report attached"
        self.assertEqual(ocr.enrich({}, Mail({"raw_message": IMAGE_ONLY})), {"ocr_text_hit": ""})

    def test_mail_with_text_or_without_binary_is_skipped(self):
        database.set_config("ocr_enabled", "true")
        texty = IMAGE_ONLY.replace(b"\r\n \r\n", b"\r\n" + b"A real paragraph of text. " * 4 + b"\r\n")
        self.assertEqual(ocr.enrich({}, Mail({"raw_message": texty})), {})
        ocr.shutil.which = lambda name: None
        self.assertEqual(ocr.enrich({}, Mail({"raw_message": IMAGE_ONLY})), {})
        self.assertEqual(self.runs, [])

    def test_tesseract_failure(self):
        def broken(args, **kwargs):
            raise subprocess.TimeoutExpired(args, 20)
        ocr.subprocess.run = broken
        self.assertEqual(ocr.image_text(PNG), "")
        ocr.subprocess.run = lambda args, **kw: subprocess.CompletedProcess(args, 1, b"", b"bad image")
        self.assertEqual(ocr.image_text(PNG), "")

    def test_large_or_broken_image_is_not_read(self):
        orig = ocr.MAX_PIXELS
        try:
            ocr.MAX_PIXELS = 15
            self.assertEqual(ocr.image_text(PNG), "")
        finally:
            ocr.MAX_PIXELS = orig
        self.assertEqual(ocr.image_text(b"not an image"), "")
        self.assertEqual(self.runs, [])
        self.assertTrue(ocr.image_text(PNG).startswith("Pay"))


if __name__ == "__main__":
    unittest.main()
