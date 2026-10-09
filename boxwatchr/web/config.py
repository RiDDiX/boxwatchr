# init_app() imports this module; the settings and feature pages register
# their routes on import. /config itself lives in settings.
from boxwatchr.web import settings, security, notifications, maintenance  # noqa: F401
from boxwatchr.web import quarantine, rescan, campaigns, newsletters, senders  # noqa: F401
