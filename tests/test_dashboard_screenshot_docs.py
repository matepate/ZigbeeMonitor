"""Documentation screenshot publication must not mislabel legacy images."""
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from scripts import generate_dashboard_screenshots as screenshots


class ScreenshotDocsTests(unittest.TestCase):
    def test_readme_slots_cover_every_new_image_and_are_idempotent(self):
        readme = (screenshots.ROOT / "README.md").read_text(encoding="utf-8")
        updated = screenshots.updated_readme(readme)
        for name in screenshots.SCREENSHOTS:
            self.assertIn(f"](docs/screenshots/{name}.png)", updated)
        self.assertIn("were regenerated from the production dashboard", updated)
        self.assertEqual(updated, screenshots.updated_readme(updated))

    def test_invalid_or_missing_png_fails_verification(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            with self.assertRaises(FileNotFoundError):
                screenshots.verify_images(directory, ["missing"])
            (directory / "broken.png").write_bytes(b"not a PNG")
            with self.assertRaises(ValueError):
                screenshots.verify_images(directory, ["broken"])

    def test_failed_browser_run_preserves_saved_images_and_readme(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "frontend/dist").mkdir(parents=True)
            (root / "frontend/dist/index.html").touch()
            output = root / "docs/screenshots"
            output.mkdir(parents=True)
            image = output / "01-live-summary.png"
            image.write_bytes(b"old image")
            readme = root / "README.md"
            readme.write_text("Old status", encoding="utf-8")

            def interrupted_render(args):
                (args.output / image.name).write_bytes(b"new image")
                raise RuntimeError("Browser failed")

            with patch.object(screenshots, "ROOT", root), patch.object(
                    screenshots, "render", side_effect=interrupted_render), patch(
                    "sys.argv", ["generate_dashboard_screenshots.py"]):
                with self.assertRaisesRegex(RuntimeError, "Browser failed"):
                    screenshots.main()
            self.assertEqual(image.read_bytes(), b"old image")
            self.assertEqual(readme.read_text(encoding="utf-8"), "Old status")


if __name__ == "__main__":
    unittest.main()
