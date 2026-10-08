#!/bin/sh
# supervisord event listener. When a core program enters FATAL (supervisord
# gave up restarting it), stop supervisord so the container exits with 1.
# Protocol: http://supervisord.org/events.html

while :; do
    printf 'READY\n'
    IFS= read -r header || exit 0
    len=${header##*len:}
    payload=$(head -c "$len")

    case "$header" in
        *eventname:PROCESS_STATE_FATAL*)
            name=${payload#processname:}
            name=${name%% *}
            case "$name" in
                boxwatchr|rspamd|redis|unbound)
                    echo "ERROR: $name could not be kept running, stopping the container." >&2
                    # Read by the entrypoint, which then exits non-zero.
                    touch /run/supervisor/fatal
                    kill -TERM "$PPID"
                    ;;
            esac
            ;;
    esac

    printf 'RESULT 2\nOK'
done
