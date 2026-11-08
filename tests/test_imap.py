import unittest
from unittest import mock

import support  # noqa: F401 - sets up the data dir before boxwatchr imports
from boxwatchr import config, imap


def client(*capabilities):
    fake = mock.Mock()
    fake.has_capability.side_effect = lambda name: name in capabilities
    return fake


class MoveTests(unittest.TestCase):
    def setUp(self):
        self._saved = config.DRYRUN
        config.DRYRUN = False

    def tearDown(self):
        config.DRYRUN = self._saved

    def test_without_move_uidplus_expunges_only_that_uid(self):
        fake = client("UIDPLUS")
        imap.move_message(fake, 7, "Junk")
        fake.copy.assert_called_once_with([7], "Junk")
        fake.delete_messages.assert_called_once_with([7])
        fake.expunge.assert_called_once_with([7])

    def test_without_move_or_uidplus_nothing_is_expunged(self):
        fake = client()
        imap._no_uidplus_logged = False
        with mock.patch.object(imap.logger, "info") as info:
            imap.move_message(fake, 7, "Junk")
            imap.move_message(fake, 8, "Junk")
        self.assertEqual(fake.delete_messages.call_args_list, [mock.call([7]), mock.call([8])])
        fake.expunge.assert_not_called()
        self.assertEqual(info.call_count, 1)

    def test_failed_delete_after_copy_raises(self):
        fake = client("UIDPLUS")
        fake.delete_messages.side_effect = RuntimeError("NO")
        fake.search.return_value = [7]
        with mock.patch.object(imap.logger, "error") as error, self.assertRaises(RuntimeError):
            imap.move_message(fake, 7, "Junk")
        self.assertIn("both folders", error.call_args_list[0][0][0])
        fake.copy.assert_called_once_with([7], "Junk")
        fake.expunge.assert_not_called()


class SearchTests(unittest.TestCase):
    def test_enumerating_searches_skip_deleted_mail(self):
        fake = mock.Mock()
        fake.search.return_value = [1, 2]
        self.assertEqual(imap.get_existing_uids(fake), {1, 2})
        self.assertIn("UNDELETED", fake.search.call_args[0][0])
        imap.search_since(fake, "2026-01-01")
        self.assertIn("UNDELETED", fake.search.call_args[0][0])
        self.assertTrue(imap.uid_exists(fake, 7))
        self.assertEqual(fake.search.call_args[0][0], ["UID", "7", "UNDELETED"])


if __name__ == "__main__":
    unittest.main()
