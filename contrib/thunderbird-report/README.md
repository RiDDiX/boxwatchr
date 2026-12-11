# boxwatchr report for Thunderbird

Adds two entries to the message list's context menu in Thunderbird 115 and later:

- **boxwatchr: report as spam**
- **boxwatchr: report as not spam**

You don't need this add-on to report. When you mark a message as junk or not junk in Thunderbird or any other mail client, boxwatchr picks it up from the `$Junk` and `$NotJunk` keywords the client sets and from messages moved out of the spam folder back to the inbox (on Gmail, from moves into and out of Spam), and reports it the same way, except that such reports never change the block and allow lists. Not junk only counts for mail that was junk before. Each account has a setting for this, on for new accounts and off for accounts from before 2.4.0. The add-on is still handy for a client that does neither, or to report a message without marking or moving it.

Each selected message is sent as-is to boxwatchr's `/api/report` with your API token. boxwatchr trains rspamd with it, adds the sender to the account's block or allow list (if the account has "Add reported senders to lists" on) and moves the message on the server when it finds it by its Message-ID: reported spam from the watched folder to the spam folder, reported not-spam from the spam folder back to the watched folder. Thunderbird itself doesn't move anything; the move shows up on the next folder sync. A notification says how many messages were reported and why any failed.

## Install

1. In boxwatchr, open **Accounts**, edit the account and click **Create a token** under "Report from your mail client". Copy the token, it is shown only once.
2. Pack the four files of this folder into a zip with the files at the top level, and name it `.xpi`:

   ```
   cd contrib/thunderbird-report
   zip ../boxwatchr-report.xpi manifest.json background.js options.html options.js
   ```

   On Windows, select the four files, choose **Send to > Compressed (zipped) folder** and rename the zip to `boxwatchr-report.xpi`.
3. In Thunderbird open **Tools > Add-ons and Themes**, click the gear icon, choose **Install Add-on From File...** and pick the `.xpi`. The add-on isn't signed; Thunderbird installs unsigned add-ons and asks you to confirm the permissions.
4. Open the add-on's **Options**: enter the address you open the boxwatchr dashboard with (for example `https://boxwatchr.example.lan`, including a sub-path if you serve it under one) and the token, then **Save**.

To try it without installing, use **Tools > Developer Tools > Debug Add-ons > Load Temporary Add-on** and pick `manifest.json`. A temporary add-on is gone after a restart.

## Notes

- One token belongs to one boxwatchr account. The add-on holds one address and token, so the list entries and moves go to that account. Bayes training is shared by all accounts either way.
- The server takes 60 reports a minute per token. With a bigger selection the add-on waits a minute and carries on.
- Messages over 25 MB are refused.
- Use the dashboard's final HTTPS address, with a certificate Thunderbird trusts. If you have an older HTTP address saved, update it in the add-on's options. If the reverse proxy asks for a login, exclude `/api/report` from that prompt because the report already authenticates with its token.
- The add-on needs permission to read messages, add context menu entries, show notifications, store the address and token, and connect to the HTTPS address you choose.
