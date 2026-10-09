"""Restart a program supervisord runs in the container (boxwatchr, rspamd,
redis, unbound), through the same supervisorctl call the rspamd page uses."""

import re

from boxwatchr import config, rspamd_admin
from boxwatchr.logger import get_logger

logger = get_logger("boxwatchr.supervisor")

_PROGRAM_RE = re.compile(r"^[a-z][a-z0-9_-]{0,31}$")


def can_restart():
    return rspamd_admin.can_restart()


def restart(program):
    """Restart one supervisord program. Returns (ok, output)."""
    if not isinstance(program, str) or not _PROGRAM_RE.fullmatch(program):
        raise ValueError("not a program name: %r" % (program,))
    if not can_restart():
        return False, "%s can only be restarted inside the boxwatchr container (SUPERVISOR_PASSWORD is not set)." % program
    # Its own session, so restarting boxwatchr itself does not take supervisorctl down with it.
    code, output = rspamd_admin._run([rspamd_admin.SUPERVISORCTL, "-c", config.SUPERVISOR_CONF, "restart", program],
                                     rspamd_admin.RESTART_TIMEOUT)
    ok = code == 0 and "ERROR" not in output
    logger.info("%s restart: %s (exit code %s)", program, "done" if ok else "failed", code)
    return ok, rspamd_admin._tail(output)
