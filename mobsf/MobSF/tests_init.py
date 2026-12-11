"""Unit tests for mobsf.MobSF.init."""
import tempfile
from pathlib import Path
from unittest import mock

from django.test import SimpleTestCase

from mobsf.MobSF import init


class FirstRunTests(SimpleTestCase):

    def test_secret_file_write_failure_names_the_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            # The parent directory does not exist, so writing the
            # secret file fails with an OSError.
            secret_file = Path(tmp) / 'missing' / 'secret'
            with mock.patch.dict('os.environ', {}, clear=False) as env:
                env.pop('MOBSF_SECRET_KEY', None)
                with self.assertRaisesRegex(
                        Exception,
                        'Secret file generation failed') as ctx:
                    init.first_run(secret_file, tmp, tmp)
        self.assertIn(str(secret_file), str(ctx.exception))
        self.assertIsInstance(ctx.exception.__cause__, OSError)
