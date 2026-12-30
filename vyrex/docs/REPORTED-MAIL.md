# Reported e-mails

People at the site forward a suspicious e-mail to one address. VYREX reads it, answers that person, and
opens one case for the message, however many people report it. An analyst then decides what it is.

## What people get

| Answer | When | What it says |
|---|---|---|
| Dangerous | two strong signs, or an address that is on a list here | Do not open it, delete it, and tell the security team if you already did |
| Not sure | one strong sign or two weak ones | Wait, a person is looking |
| Nothing found | no sign | That does not prove that it is safe |
| All right | an analyst decided it | A person looked, you can use it |

VYREX never says "safe" by itself. When an analyst decides, everybody who was told something else gets a
second answer. The signs are the ones of the page E-mail check ([ANALYST-TOOLS.md](ANALYST-TOOLS.md)).

Forwarding as an attachment is best, because the original then keeps the lines that show who sent it. An
ordinary forward from Gmail, Outlook or Apple Mail works too, and the answer says what could not be
checked. Forwards with headings in another language than English have to be sent as an attachment.

## What the SOC gets

- One case for each message, with the people counted in its title. It is high for a dangerous one and medium
  when VYREX is not sure. The alert goes out like any other, also to Slack.
- For three days VYREX looks every five minutes whether a machine contacted an address of the message or met
  one of its files after it was sent. Then the case becomes critical (high if VYREX was not sure).
- The page Reported e-mails, under Investigate, with the reasons, the people and two buttons.

"It is phishing" makes every machine watch for the links and files you leave ticked. Take out an address
that belongs to a real company whose account was stolen. A program's judgement alone never puts anything on
a watch list. "It is harmless" closes the case, unless it holds findings or actions of its own.

## Setting it up

You need a mailbox only for this, such as report@site.edu, with IMAP and a password. Then, on the server:

```
make mail
```

It asks for the mail server, the mailbox and your mail domains, keeps the answers in `.env`, restarts the
API, opens the mailbox once and sends it a test message. `make mail OFF=1` stops the reading.

On a sealed site the closed network has no way to any other computer, so `make mail` also adds
`docker-compose.airgap.mail.yml`. That is one program, `mailgate`, which leads to the address of your mail
server and refuses to start with an address on the internet. Alerts by e-mail need it as well. On
Kubernetes, open the server in `networkPolicy.localServers`, put `REPORT_IMAP_HOST` and the others in
`api.settings` (`OWN_DOMAINS` is called `OWN_DOMAINS_RAW` there) and the passwords in the secret `soc-api-extra`.

Mailboxes at Microsoft 365 do not take a password over IMAP any more, only OAuth, which VYREX does not
speak. There, use a mailbox on another server or forward it to one. Gmail wants an app password.

## What it is careful about

- The mailbox is opened read-only. Nothing is moved, marked or deleted, and VYREX remembers its place
  itself, so a report is not lost when a colleague opens it first.
- Only people of `OWN_DOMAINS` get an answer. Mail from outside, from programs and with a sender that the
  mail server found to be forged is counted and left alone.
- Whoever writes a phishing mail can also write "the sender was checked" into it. VYREX believes that line
  only from the server that received the report too. `MAIL_AUTH_SERVER` names it, if yours adds no such line to
  internal mail.
- One person can open at most 20 new messages an hour. A message that an analyst called harmless is looked at again
  when a copy comes with another link.
- The text of a message is not stored. Kept for a year (`REPORT_KEEP_DAYS`): subject, sender, signs, links,
  hashes of the files, and who reported it.

## What was tested, and what was not

On 31 December 2026 six reports went through an IMAP server and an SMTP server that are not part of VYREX. The
five people of the site had their answers within 4 seconds, and the stranger got none. An analyst decided in
a browser, changed the decision, and the person heard both times. On a closed Docker network the mail passed
through `mailgate`, and there was no way without it. A contact written into a real OpenSearch was found, and a
contact from nine days before the message was not counted.

It has not run with a real mail provider or with real phishing mails of a site. How often the answers are
right is therefore not known. The four forward formats in the tests were written after the usual look of
those programs, not taken from them.
