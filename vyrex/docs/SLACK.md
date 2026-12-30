# VYREX in Slack

Many security teams talk in Slack. VYREX can join the SOC's channel like one more member of the team:
it says what happens on the machines, how bad it is, and what it did about it. People can answer it
there and ask it questions.

This page says when VYREX writes, how to connect it, and what leaves the building when you do.

## When it writes

How serious something is decides how loudly it is said.

| Level | What it means | How it is told |
|---|---|---|
| Critical | A detector saw a critical attack, a critical hole that criminals use today is open, or the risk score is 80 or more | At once, in its own message, and everybody in the channel is notified. If nobody takes it, VYREX asks again after 15 and after 60 minutes |
| High | A serious sign of an attack, the AI analyst says escalate, a case is past its time, or a part of VYREX has failed | At once, in its own message, without notifying everybody |
| Medium | A weaker sign that is not part of a case, or a weakness with a risk score from 40 to 79 | Collected. One message an hour at most: "3 medium alerts in the last hour", with a line for each |
| Low | A faint sign, or a weakness with a risk score from 20 to 39 | Only counted, in the morning message: "10 low alerts: 8 on lab-pc-2, 2 on lab-pc-1" |

An attack that is seen has the severity its detector gave it. A weakness that is merely there has its
place in the risk order. A scanner may call a hole "high" because it is bad in general; VYREX asks how
bad it is on this machine. The rule is one piece of SQL, `LEVEL_SQL` in
[attention.py](../services/api/app/attention.py).

The morning message comes at 08:00 and also says which cases are open, who has them, whether actions
wait for approval, and whether every machine is still sending.

## One case, one message

An attack is rarely one event. If every sign were a message, the channel would be unreadable within a
minute, so each case is one message with a thread:

1. The message shows the machine, what was seen, since when, the time to resolve it and the first step.
2. New signs, the analyst's verdict, a request to isolate the machine and its result go into the thread.
3. The message itself is rewritten so that it always shows how things stand. When the case is closed it
   turns green and says who closed it and how long it took.

If more than five new cases arrive at the same moment, five get their own message and the others come
as one list.

VYREX writes "Done" only after the machine has answered that it is done. A request that waits for
approval says that nothing has happened to the machine yet.

## What people can do from Slack

"I'm on it" gives the case to whoever pressed it. The console shows the same name, and the alert counts
as seen. This works for people who have linked their Slack account with their VYREX account: press
"Connect my Slack account" on the page VYREX in Slack and send the code to VYREX as a direct message.
The code works once, for ten minutes. Everybody else gets a private note that says how to link.

`@VYREX what is open right now?` is answered in a thread. The answer comes from the database (the same
code as Ask VYREX in the console), not from a language model. `@VYREX case 12` shows case 12.

Nobody can isolate a machine, block an address or approve anything from Slack. That takes two people
who are signed in to VYREX with their own accounts. A stolen Slack session must not be enough to cut a
server off, and it is not.

## Connect it

You need a Slack workspace in which you may add apps. It takes about ten minutes.

1. Open the page Automate, VYREX in Slack in the console and press "Copy the app manifest".
2. Go to api.slack.com/apps, press Create New App, choose "From a manifest", pick your workspace and
   paste it. The manifest asks for three permissions: write messages, see messages that mention VYREX,
   and read direct messages sent to VYREX. It cannot read the rest of your channels.
3. Press Install App. Copy the Bot User OAuth Token (`xoxb-`).
4. Under Basic Information, App-Level Tokens, make a token with the permission `connections:write`
   (`xapp-`). Without it VYREX only writes: no button, no questions.
5. In Slack, write `/invite @VYREX` in your SOC channel. Copy the channel's ID from the bottom of its
   details.
6. On the VYREX server:

```bash
make slack
```

It asks for the two tokens and the channel, keeps them in `.env`, restarts the API and sends a test
message. The tokens are not shown while you paste them. `make slack OFF=1` takes them out again.

| Setting in `.env` | What it does |
|---|---|
| `SLACK_DETAILS` | `full`, or `short`: no machine, person, address or weakness is named |
| `SLACK_MENTION` | Who is notified by a critical alert: `channel`, `here`, `none`, or the ID of a user group |
| `SLACK_DAILY_AT`, `SITE_TIMEZONE` | When the morning message comes. Empty: never |
| `CONSOLE_URL` | The address people open VYREX with. Without it messages have no links |

## Slack and the air gap

VYREX is built to run without the internet, and Slack is on the internet. Both are true at the same
time only if you decide it, so this is off until somebody puts a token on the server.

With `SLACK_DETAILS=full` Slack stores the names of your machines and what was found on them. With
`short` it stores "Critical: suspected attack on a machine, case 12", and the details stay here.

A sealed installation has no route to Slack. `make slack` then starts one extra program, `slackgate`,
with one leg outside. It lets connections through to `slack.com` and the names directly under it, on
port 443, and refuses everything else. The messages are encrypted between VYREX and Slack; the gate
cannot read them. VYREX opens the connection for buttons and questions itself, so nothing on the
internet can call in. `make airgap-verify` tries the gate each time, and the console says "sealed, but
for Slack" from then on.

A site that may not send anything out leaves this off. E-mail through the site's own mail server
works without the internet. On a sealed site `make mail` opens the way to that server. A chat server inside
the building (a chat hook on the page Alerting, plain text) can only be reached from a sealed Kubernetes
installation (`networkPolicy.localServers`), not from a sealed Docker one.

## What was tested, and what was not

On 27 December 2026 the whole chain ran on a sealed test installation: a real attack inside the test
agent, the message in the channel, linking an account, taking the case, asking questions, two
approvals in the console, the address blocked by the agent, and the case closed. The other side was a
pretend Slack (`services/api/tests/pretend_slack.py`) that refuses what the real one refuses.

The real Slack was reached through the gate and turned down a made-up token, as it should. A real
workspace has not been used yet, because that needs somebody's tokens. Slack's own limits were taken
from its documentation on that day.

The Helm chart passes these settings on (`api.settings`, and the tokens in the secret
`soc-api-extra`), but it has no `slackgate` and its network policy does not open a way to Slack.

## When something does not work

The page VYREX in Slack says in words what Slack answered last. The most common ones:

| It says | What to do |
|---|---|
| VYREX is not in the channel yet | Write `/invite @VYREX` in the channel |
| Slack does not accept the bot token | Copy the token again: Install App, Bot User OAuth Token |
| The app lacks a permission | Paste the manifest again and reinstall the app |
| slack.com does not answer | The server has no way to the internet. On a sealed site run `make slack` |

An alert that could not be sent is tried again for hours. The page Alerting shows each try.
