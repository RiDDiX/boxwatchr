# Only reachable from inside the container. boxwatchr sends message bodies,
# so rspamd never needs to read files by path.
bind_socket = "127.0.0.1:11333";
allow_file_and_shm_inputs = false;
