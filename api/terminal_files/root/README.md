# OUTLOOP WAF terminal

You are in a small Linux-style filesystem that lives in this browser tab.
Ordinary commands (ls, cat, grep, nano ...) run here and are never sent to a
server. The `waf` and `curl` commands talk to this site's real API.

## Try this

    waf status
    waf inspect "1 OR 1=1"
    cat payloads/xss.txt | waf inspect
    tail -f /var/log/waf/threats.log
    curl -i /api/health

## What is here

    payloads/                    one file for each sandbox preset
    scripts/                     copies of the scripts in the repository
    /etc/outloop/rules.conf      what the firewall checks for
    /var/log/waf/threats.log     blocked requests, live while this page is open

`waf rules` and the blocklist commands need the admin key: run `waf login`.

Your changes to files are kept in this browser. `reset` restores the defaults.
Type `help` for all commands, or `man <command>` for one of them.
