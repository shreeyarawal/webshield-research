# WebShield search-policy experiment

This variant logs a match on the SQL keyword rule for review on the current search route. The route renders escaped search text and does not run a database query. The test checks that the legitimate search receives HTTP 200 and that the rule ID is retained. The policy is specific to this route. If the route later performs a database lookup, bind user input as query parameters.

Run this archive from its own folder. Use port 5001 if the baseline server is still running on port 5000. Its SQLite file is initialized separately, so create its own test account if you want to view the dashboard. Baseline Kali evidence remains associated with the baseline build.

## Original rebuild instructions

This is a new local Flask and SQLite prototype based on the design in the research paper. It uses SQLite parameter binding, Werkzeug password hashing, session and CSRF checks, browser security headers, search rate limiting, and three illustrative input rules. The search limiter is shared by the local process and resets at restart. The dashboard shows counts and rule IDs without logging submitted text or credentials.

## Run inside Kali

Unzip the archive. Open a terminal inside the extracted webshield-rebuild folder and run:

    python3 -m venv .venv
    source .venv/bin/activate
    python -m pip install -r requirements.txt
    python -m unittest discover -s tests -v
    python -m flask --app app:create_app add-user labuser
    python -m flask --app app:create_app run --host 127.0.0.1

Use a unique lab password of at least 12 characters. Open http://127.0.0.1:5000 from the browser inside Kali. Try a normal search, open the dashboard before signing in, then sign in and verify that the dashboard shows events. Keep this development app on loopback.

## Research record

Record the new build and environment separately from the original November pilot. Its original 16 cases, false positive, and timing measurements cannot be attributed to this implementation. The tests in this package cover basic defensive controls. They do not establish detector accuracy or comparative firewall performance. Capture fresh labeled evaluation results and record which software version produced them. Ask the professor whether to include the original pilot and rebuild as separate study phases. Disclose AI assistance with this rebuild in the paper.
