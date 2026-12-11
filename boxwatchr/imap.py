import imaplib
import re
import ssl
import time
import threading
from email import message_from_bytes
from imapclient import IMAPClient
from imapclient.exceptions import LoginError
from boxwatchr import config, database, oauth2
from boxwatchr.logger import get_logger

logger = get_logger("boxwatchr.imap")

IDLE_TIMEOUT = 1740  # 29 minutes, RFC 2177 recommended maximum before server-side timeout (typically 30m)
RESCAN_INTERVAL = 300  # 5 minutes
_FOLDER_CACHE_TTL = 30.0
HEADER_FETCH_BATCH = 200
_MESSAGE_ID_RE = re.compile(r'<[^\s(){}%*"\\<>]+>')
TLS_MODES = ("ssl", "starttls")

# Server responses that mean the credentials are wrong. Anything else a
# login can fail with (throttling, maintenance, "try again later") is
# treated as transient and retried with backoff.
_AUTH_FAILURE_MARKERS = (
    "authenticationfailed",
    "invalid credentials",
    "login failed",
    "authentication failed",
)

_folder_cache = {}  # {account key: (expires, [folder names])}
_folder_cache_lock = threading.Lock()

def _account_key(account):
    return account.get("id") or (account["host"], account["port"], account["username"])

def get_folder_list(account):
    key = _account_key(account)
    with _folder_cache_lock:
        cached = _folder_cache.get(key)
        if cached and cached[0] > time.monotonic():
            return list(cached[1])

    try:
        client = connect(account=account)
        try:
            folders = sorted(name for flags, delimiter, name in client.list_folders())
        finally:
            client.logout()
    except Exception as e:
        logger.warning("Could not fetch IMAP folder list: %s", e)
        return []

    with _folder_cache_lock:
        _folder_cache[key] = (time.monotonic() + _FOLDER_CACHE_TTL, folders)
    return list(folders)

class FatalImapError(Exception):
    pass

class MessageGone(imaplib.IMAP4.error):
    """The message is no longer in the folder, moved or deleted elsewhere."""

_GONE_MARKERS = ("expungeissued", "no longer exist", "invalid messageset", "message doesn't exist")

def _raise_if_gone(client, uid, error):
    text = str(error).lower()
    gone = any(marker in text for marker in _GONE_MARKERS)
    if not gone:
        try:
            gone = not client.search(["UID", str(uid)])
        except Exception:
            return
    if gone:
        raise MessageGone("UID %s is gone: %s" % (uid, error)) from error

def is_auth_failure(error):
    text = str(error).lower()
    return any(marker in text for marker in _AUTH_FAILURE_MARKERS)

def _auth_type(account):
    """password or oauth2. Account dicts that predate oauth2 are looked up."""
    if "auth_type" in account:
        return account["auth_type"] or "password"
    if not account.get("id"):
        return "password"
    return database.account_options(account["id"])["auth_type"] or "password"

def _oauth2_credentials(account, mode):
    try:
        provider = account.get("oauth_provider")
        if provider is None:
            provider = database.account_options(account.get("id"))["oauth_provider"]
        host, mechanism = oauth2.imap_settings(provider, account["host"], account["port"], mode)
        token = oauth2.access_token(dict(account, oauth_provider=provider))
        return host, mechanism, token
    except oauth2.SignInRequired as e:
        raise FatalImapError("OAuth2 sign-in needed: %s" % e) from None


def connect(tls_mode=None, account=None, *, timeout=60):
    if account is None and config.ACCOUNT_ID:
        row = database.get_account(config.ACCOUNT_ID)
        if row is not None:
            account = config.account_dict(row)
    if account:
        host = account["host"]
        port = account["port"]
        username = account["username"]
        password = account["password"]
        mode = tls_mode if tls_mode is not None else account.get("tls_mode", "ssl")
        auth_type = _auth_type(account)
    else:
        host = config.IMAP_HOST
        port = config.IMAP_PORT
        username = config.IMAP_USERNAME
        password = config.IMAP_PASSWORD
        mode = tls_mode if tls_mode is not None else config.IMAP_TLS_MODE
        auth_type = "password"

    if mode not in TLS_MODES:
        raise FatalImapError("Choose SSL or STARTTLS for IMAP.")
    if auth_type not in ("password", "oauth2"):
        raise FatalImapError("Choose a supported IMAP sign-in method.")
    if auth_type == "oauth2":
        host, mechanism, token = _oauth2_credentials(account, mode)
    logger.debug("Connecting to IMAP server %s:%s (tls_mode=%s)", host, port, mode)
    client = None
    connected = False
    try:
        use_ssl = mode == "ssl"
        context = ssl.create_default_context()
        client = IMAPClient(host, port=port, ssl=use_ssl, ssl_context=context if use_ssl else None, timeout=timeout)
        if mode == "starttls":
            client.starttls(ssl_context=context)
        logger.debug("TCP connection established to %s:%s", host, port)
        if auth_type == "oauth2":
            if mechanism == "OAUTHBEARER":
                client.oauthbearer_login(username, token)
            else:
                client.oauth2_login(username, token)
        else:
            client.login(username, password)
        logger.debug("Logged in as %s", username)
        connected = True
        return client
    except LoginError as e:
        if is_auth_failure(e):
            raise FatalImapError("IMAP authentication failed.") from None
        raise LoginError("The IMAP server refused authentication.") from None
    except FatalImapError:
        raise
    except Exception as e:
        if auth_type == "oauth2":
            raise OSError("Could not establish an OAuth2 IMAP connection.") from None
        logger.error("Failed to connect to IMAP server: %s", e)
        raise
    finally:
        if client is not None and not connected:
            try:
                client.shutdown()
            except Exception:
                pass

def select_folder(client, folder=None, readonly=False):
    folder = folder or config.IMAP_FOLDER
    logger.debug("Selecting folder: %s (readonly=%s)", folder, readonly)
    try:
        info = client.select_folder(folder, readonly=readonly)
        logger.debug("Folder %s selected: %s message(s)", folder, info.get(b"EXISTS", "?"))
        return info
    except Exception as e:
        logger.error("Failed to select folder %s: %s", folder, e)
        raise

def fetch_message(client, uid):
    """Fetch one message. Returns the fetch response, or None when the
    server didn't return that UID (expunged in the meantime)."""
    logger.debug("Fetching message UID %s (BODY.PEEK[] + SIZE + ENVELOPE + FLAGS)", uid)
    try:
        response = client.fetch([uid], ["BODY.PEEK[]", "RFC822.SIZE", "ENVELOPE", "FLAGS"])
    except Exception as e:
        logger.error("Failed to fetch message UID %s: %s", uid, e)
        raise
    msg_data = response.get(uid)
    if not msg_data:
        logger.debug("UID %s missing from fetch response", uid)
        return None
    logger.debug("Fetched message UID %s: %s bytes", uid, msg_data.get(b"RFC822.SIZE", 0))
    return response

def fetch_headers(client, uids):
    """Fetch envelope, size and header block (no body) for many UIDs."""
    result = {}
    uids = sorted(uids)
    for start in range(0, len(uids), HEADER_FETCH_BATCH):
        batch = uids[start:start + HEADER_FETCH_BATCH]
        result.update(client.fetch(batch, ["BODY.PEEK[HEADER]", "RFC822.SIZE", "ENVELOPE"]))
    return result

def clean_message_id(value):
    """The Message-ID when it is one <...> token of printable ASCII without
    spaces, quotes, parentheses, braces or IMAP wildcards, else "". Only such
    a value is ever put into an IMAP SEARCH: a folded line or a {n} literal
    from a crafted header would otherwise reach the server as a command."""
    value = (value or "").strip() if isinstance(value, str) else ""
    if len(value) <= 998 and value.isascii() and value.isprintable() and _MESSAGE_ID_RE.fullmatch(value):
        return value
    return ""

def search_message_id(client, message_id):
    """UIDs in the selected folder whose Message-ID is exactly message_id.
    SEARCH HEADER matches substrings, so each hit's header is fetched and
    compared. [] for a Message-ID clean_message_id does not accept."""
    if not message_id or clean_message_id(message_id) != message_id:
        return []
    uids = client.search(["HEADER", "Message-ID", message_id])
    if not uids:
        return []
    found = []
    for uid, data in client.fetch(uids, ["BODY.PEEK[HEADER.FIELDS (MESSAGE-ID)]"]).items():
        block = next((v for k, v in data.items() if k.upper().startswith(b"BODY[HEADER.FIELDS")), b"")
        if isinstance(block, bytes) and str(message_from_bytes(block).get("Message-ID") or "").strip() == message_id:
            found.append(uid)
    return sorted(found)

def uid_exists(client, uid):
    return bool(client.search(["UID", str(uid), "UNDELETED"]))

def search_since(client, since_date):
    return set(client.search(["SINCE", since_date, "UNDELETED"]))

def list_folder_names(client):
    logger.debug("Listing IMAP folders")
    try:
        folders = client.list_folders()
        names = [name for _flags, _delim, name in folders]
        logger.debug("Found %s folder(s)", len(names))
        return names
    except Exception as e:
        logger.error("Failed to list IMAP folders: %s", e)
        raise


# RFC 6154 special-use flags, keyed by their lowercase form since servers
# vary the case.
SPECIAL_USE_FLAGS = {f.lower(): f for f in ("\\All", "\\Archive", "\\Drafts", "\\Flagged", "\\Junk", "\\Sent", "\\Trash")}

def special_use_folders(client):
    """{flag: folder name} for the special-use flags in the LIST response,
    e.g. {"\\Junk": "Spam", "\\Trash": "Deleted Items"}."""
    result = {}
    for flags, _delim, name in client.list_folders():
        for flag in flags or ():
            flag = flag.decode("ascii", errors="replace") if isinstance(flag, bytes) else str(flag)
            canonical = SPECIAL_USE_FLAGS.get(flag.lower())
            if canonical:
                result.setdefault(canonical, name)
    return result

# RFC 6154 roles by the folder's own name, for servers that let a client
# set them (CREATE-SPECIAL-USE). Mail clients map a flagged folder without
# asking; without the flag they go by these names anyway.
SPECIAL_USE_BY_NAME = {
    "junk": b"\\Junk", "spam": b"\\Junk", "junk e-mail": b"\\Junk", "junk email": b"\\Junk",
    "trash": b"\\Trash", "deleted items": b"\\Trash", "deleted messages": b"\\Trash",
    "archive": b"\\Archive", "archives": b"\\Archive",
}


def special_use_for(name):
    """The special-use attribute a folder of this name stands for, or None."""
    leaf = re.split(r"[./]", name or "")[-1].strip().lower()
    return SPECIAL_USE_BY_NAME.get(leaf)


def ensure_folder(client, name):
    """Create the folder unless it exists, flagged with its special use when
    the server allows that, and subscribe it so clients list it. Returns
    True when it was created."""
    if client.folder_exists(name):
        return False
    use = special_use_for(name) if client.has_capability("CREATE-SPECIAL-USE") else None
    try:
        if use:
            # imapclient has no CREATE with arguments; the server may still say
            # NO (another folder has the role), then a plain CREATE will do.
            typ, _ = client._raw_command(b"CREATE", [client._normalise_folder(name), b"(USE (" + use + b"))"], uid=False)
            if typ != "OK":
                use = None
        if not use:
            client.create_folder(name)
    except Exception:
        # Created in the meantime by someone else is fine.
        if client.folder_exists(name):
            return False
        raise
    try:
        client.subscribe_folder(name)
    except Exception as e:
        logger.warning("Created folder %s but could not subscribe it: %s", name, e)
    with _folder_cache_lock:
        _folder_cache.clear()
    logger.info("Created folder %s%s", name, " (%s)" % use.decode() if use else "")
    return True


def create_missing_destinations(client, account_id, folder_names):
    """Create the rule destinations of the account that are not in
    folder_names, when the create_missing_folders setting is on. Returns
    folder_names plus what was created; what could not be created stays a
    missing destination (rules.refresh_missing_destinations)."""
    from boxwatchr import rules
    names = list(folder_names)
    missing = rules.refresh_missing_destinations(account_id, names)
    if not missing or not config.enabled("create_missing_folders"):
        return names
    for name in missing:
        try:
            ensure_folder(client, name)
            names.append(name)
        except Exception as e:
            logger.warning("Could not create the folder %s: %s", name, e)
    rules.refresh_missing_destinations(account_id, names)
    return names


def get_existing_uids(client):
    logger.debug("Fetching existing UIDs")
    try:
        # \Deleted originals a move left behind on servers without UIDPLUS are not new mail.
        uids = client.search(["ALL", "UNDELETED"])
        logger.debug("Found %s existing messages", len(uids))
        return set(uids)
    except Exception as e:
        logger.error("Failed to fetch existing UIDs: %s", e)
        raise

def watch(client, known_uids, callback, account, stop_event, rescan_callback=None, flags_callback=None):
    """Watch the selected folder on client until stop_event is set.

    known_uids is the set of UIDs already handled. rescan_callback, if
    given, runs every RESCAN_INTERVAL and returns the folder's current UID
    set. flags_callback, if given, gets (client, uids) for messages whose
    flags changed while idling (IDLE only). Exceptions from the connection
    propagate so the caller reconnects.
    """
    folder = account["folder"]
    logger.info("Watching %s for new mail (%s existing messages)", folder, len(known_uids))
    if client.has_capability("IDLE"):
        logger.info("IMAP IDLE is supported, using push notifications")
        _watch_idle(client, known_uids, callback, stop_event, rescan_callback, flags_callback)
    else:
        poll_interval = account["poll_interval"]
        logger.warning("IMAP IDLE is not supported, falling back to polling every %s seconds", poll_interval)
        _watch_poll(client, known_uids, callback, poll_interval, stop_event, rescan_callback)

def _dispatch_new(client, known_uids, callback, stop_event=None):
    current_uids = get_existing_uids(client)
    new_uids = current_uids - known_uids
    removed_uids = known_uids - current_uids

    if removed_uids:
        logger.debug("UIDs removed from folder since last check: %s", sorted(removed_uids))
    if not new_uids:
        logger.debug("No new messages")
        return current_uids

    logger.info("Detected %s new message(s): UIDs %s", len(new_uids), sorted(new_uids))
    for uid in sorted(new_uids):
        if stop_event is not None and stop_event.is_set():
            # The rest is untracked, so the next startup scan picks it up.
            break
        # A fetch failure is a connection problem: let it propagate.
        message = fetch_message(client, uid)
        if message is None:
            logger.info("UID %s disappeared before it could be fetched, skipping", uid)
            continue
        logger.debug("Dispatching callback for new message UID %s", uid)
        try:
            callback(client, uid, message)
        except Exception as e:
            # Not tracked in the database, so the next rescan retries it.
            logger.error("Failed to process UID %s: %s", uid, e)
    return current_uids

def _rescan(client, known_uids, rescan_callback):
    logger.info("Running periodic rescan")
    result = rescan_callback(client)
    return result if isinstance(result, set) else known_uids

def flag_change_uids(client, responses):
    """UIDs of the messages an IDLE FETCH FLAGS response is about. Servers
    send sequence numbers, so those are turned into UIDs with one FETCH."""
    uids, seqs = set(), set()
    for response in responses:
        if len(response) < 3 or response[1] != b"FETCH" or not isinstance(response[2], tuple):
            continue
        items = response[2]
        data = dict(zip(items[::2], items[1::2], strict=False))
        if b"FLAGS" not in data:
            continue
        if isinstance(data.get(b"UID"), int):
            uids.add(data[b"UID"])
        elif isinstance(response[0], int):
            seqs.add(response[0])
    if seqs:
        use_uid = client.use_uid
        client.use_uid = False
        try:
            fetched = client.fetch(sorted(seqs), ["UID"])
        finally:
            client.use_uid = use_uid
        uids.update(d[b"UID"] for d in fetched.values() if isinstance(d.get(b"UID"), int))
    return uids

def _watch_idle(client, known_uids, callback, stop_event, rescan_callback=None, flags_callback=None):
    last_rescan = time.monotonic()
    while not stop_event.is_set():
        idle_started = False
        try:
            logger.debug("Starting IDLE session (timeout=%ss)", IDLE_TIMEOUT)
            client.idle()
            idle_started = True

            responses = []
            rescan_due = False
            deadline = time.monotonic() + IDLE_TIMEOUT
            while time.monotonic() < deadline:
                if stop_event.is_set():
                    break
                if rescan_callback and time.monotonic() - last_rescan >= RESCAN_INTERVAL:
                    rescan_due = True
                    break
                chunk = client.idle_check(timeout=1)
                if chunk:
                    responses = chunk
                    break

            client.idle_done()
            idle_started = False
            logger.debug("IDLE session ended: received %s server response(s)", len(responses))
            if responses:
                logger.debug("IDLE responses: %s", responses)

            if stop_event.is_set():
                break

            if rescan_due:
                known_uids = _rescan(client, known_uids, rescan_callback)
                last_rescan = time.monotonic()
                continue

            if responses:
                # Sequence numbers before processing moves anything away.
                changed = flag_change_uids(client, responses) if flags_callback is not None else set()
                before = known_uids
                known_uids = _dispatch_new(client, known_uids, callback, stop_event)
                # Flags of mail that just arrived are not a change.
                changed &= before & known_uids
                if changed:
                    flags_callback(client, changed)

        except Exception as e:
            if idle_started:
                try:
                    client.idle_done()
                except Exception:
                    pass
            logger.warning("IDLE connection interrupted: %s", e)
            raise

def _watch_poll(client, known_uids, callback, poll_interval, stop_event, rescan_callback=None):
    interval = poll_interval if poll_interval else config.IMAP_POLL_INTERVAL
    last_rescan = time.monotonic()
    while True:
        logger.debug("Polling: waiting %s seconds", interval)
        if stop_event.wait(interval):
            break
        try:
            if rescan_callback and time.monotonic() - last_rescan >= RESCAN_INTERVAL:
                known_uids = _rescan(client, known_uids, rescan_callback)
                last_rescan = time.monotonic()
                continue
            logger.debug("Polling for new messages")
            known_uids = _dispatch_new(client, known_uids, callback, stop_event)
        except Exception as e:
            logger.warning("Poll connection interrupted: %s", e)
            raise

def flag_message(client, uid, email_id=None):
    if config.DRYRUN:
        logger.info("DRYRUN: would flag UID %s", uid, extra={"email_id": email_id})
        return
    logger.debug("Flagging UID %s", uid, extra={"email_id": email_id})
    try:
        client.add_flags([uid], [b"\\Flagged"])
        logger.debug("Flagged UID %s", uid, extra={"email_id": email_id})
    except Exception as e:
        _raise_if_gone(client, uid, e)
        logger.error("Failed to flag UID %s: %s", uid, e, extra={"email_id": email_id})
        raise

def unflag_message(client, uid, email_id=None):
    if config.DRYRUN:
        logger.info("DRYRUN: would unflag UID %s", uid, extra={"email_id": email_id})
        return
    logger.debug("Unflagging UID %s", uid, extra={"email_id": email_id})
    try:
        client.remove_flags([uid], [b"\\Flagged"])
        logger.debug("Unflagged UID %s", uid, extra={"email_id": email_id})
    except Exception as e:
        _raise_if_gone(client, uid, e)
        logger.error("Failed to unflag UID %s: %s", uid, e, extra={"email_id": email_id})
        raise

def mark_read(client, uid, email_id=None):
    if config.DRYRUN:
        logger.info("DRYRUN: would mark UID %s as read", uid, extra={"email_id": email_id})
        return
    logger.debug("Marking UID %s as read", uid, extra={"email_id": email_id})
    try:
        client.add_flags([uid], [b"\\Seen"])
        logger.debug("Marked UID %s as read", uid, extra={"email_id": email_id})
    except Exception as e:
        _raise_if_gone(client, uid, e)
        logger.error("Failed to mark UID %s as read: %s", uid, e, extra={"email_id": email_id})
        raise

def mark_unread(client, uid, email_id=None):
    if config.DRYRUN:
        logger.info("DRYRUN: would mark UID %s as unread", uid, extra={"email_id": email_id})
        return
    logger.debug("Marking UID %s as unread", uid, extra={"email_id": email_id})
    try:
        client.remove_flags([uid], [b"\\Seen"])
        logger.debug("Marked UID %s as unread", uid, extra={"email_id": email_id})
    except Exception as e:
        _raise_if_gone(client, uid, e)
        logger.error("Failed to mark UID %s as unread: %s", uid, e, extra={"email_id": email_id})
        raise

_no_uidplus_logged = False

def move_message(client, uid, destination, email_id=None):
    if config.DRYRUN:
        logger.info("DRYRUN: would move UID %s to %s", uid, destination, extra={"email_id": email_id})
        return
    logger.debug("Moving UID %s to %s", uid, destination, extra={"email_id": email_id})
    try:
        if client.has_capability("MOVE"):
            logger.debug("Using IMAP MOVE extension for UID %s", uid, extra={"email_id": email_id})
            client.move([uid], destination)
        else:
            logger.debug("IMAP MOVE not available, using COPY+DELETE for UID %s", uid, extra={"email_id": email_id})
            client.copy([uid], destination)
            try:
                client.delete_messages([uid])
            except Exception:
                logger.error("Copied UID %s to %s but could not delete the original: the message now exists in both folders",
                             uid, destination, extra={"email_id": email_id})
                raise
            if client.has_capability("UIDPLUS"):
                logger.debug("Using UIDPLUS expunge for UID %s", uid, extra={"email_id": email_id})
                client.expunge([uid])
            else:
                # A bare EXPUNGE would also remove every other \Deleted message in the folder.
                global _no_uidplus_logged
                if not _no_uidplus_logged:
                    _no_uidplus_logged = True
                    logger.info("The server lacks UIDPLUS: moved messages stay in the source folder flagged \\Deleted "
                                "until the mail client expunges it", extra={"email_id": email_id})
        logger.debug("Moved UID %s to %s successfully", uid, destination, extra={"email_id": email_id})
    except Exception as e:
        _raise_if_gone(client, uid, e)
        logger.error("Failed to move UID %s to %s: %s", uid, destination, e, extra={"email_id": email_id})
        raise

def execute_action(client, action, uid, email_id=None):
    action_type = action["type"]
    dest = action.get("destination")
    if action_type == "mark_read":
        mark_read(client, uid, email_id=email_id)
    elif action_type == "mark_unread":
        mark_unread(client, uid, email_id=email_id)
    elif action_type == "flag":
        flag_message(client, uid, email_id=email_id)
    elif action_type == "unflag":
        unflag_message(client, uid, email_id=email_id)
    elif action_type == "move":
        move_message(client, uid, dest, email_id=email_id)
    elif action_type == "keep":
        logger.debug("Keeping UID %s where it is", uid, extra={"email_id": email_id})
    else:
        logger.warning("Unknown action type %r for UID %s", action_type, uid, extra={"email_id": email_id})
