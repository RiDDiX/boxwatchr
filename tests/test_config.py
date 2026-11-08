import logging
import unittest
import uuid

import support
from boxwatchr import config, database
from boxwatchr.logger import DatabaseHandler, get_logger


class LogLevelTests(unittest.TestCase):
    def setUp(self):
        support.fresh_db()
        self._saved = config.LOG_LEVEL

    def tearDown(self):
        config.LOG_LEVEL = self._saved
        config._update_log_level()

    def db_handler(self, name):
        return next(h for h in logging.getLogger(name).handlers if isinstance(h, DatabaseHandler))

    def test_new_logger_uses_the_configured_level(self):
        config.LOG_LEVEL = "WARNING"
        name = "test.%s" % uuid.uuid4().hex
        get_logger(name)
        self.assertEqual(self.db_handler(name).level, logging.WARNING)

    def test_unknown_level_in_the_database_keeps_the_previous_one(self):
        config.LOG_LEVEL = "ERROR"
        database.set_config("log_level", "LOUD")
        logging.getLogger("boxwatchr.config").handlers.clear()
        config.load()
        self.assertEqual(config.LOG_LEVEL, "ERROR")
        self.assertEqual(self.db_handler("boxwatchr.config").level, logging.ERROR)


if __name__ == "__main__":
    unittest.main()
