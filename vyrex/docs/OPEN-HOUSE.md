# VYREX World: running the open house stall

VYREX World is a 3D film that is drawn live, for visitors who know nothing about security. It shows a
small planet with a city of computers on it. Every building is a computer, and the tower in the middle
is VYREX. Attacks come one after another. Each one is a giant made of light that rises over a part of
the city: an octopus that locks the bank, a worm, a wooden horse, a black hole that pulls records out
of a hospital. The light goes out in the streets around it. The camera flies there and explains it, and VYREX
finds it. Then two large people made of light stand beside the attacker and say yes, one after the other. Only
after the second yes the tower stops it. Every giant ends in its own way, and the light comes back in a
wave. Then the next attack comes somewhere else.

After the first four attacks the camera flies up out of the city and shows what is behind VYREX, on five
floors made of light: the ten tools, three alarms that become one story, the score, the AI with its five
helpers, and the console that the team really looks at.

In the finale there is a storm, somebody cuts the internet, the whole city except the tower goes dark, and
all twelve attacks come in a chain and are stopped one by one. Then the sun rises behind the tower.

One round takes a little over 8 minutes. Nobody has to touch anything, and it goes on all day.

Everything in the show is a simulation and the page says so in the corner at every moment.

## Start it

```bash
make open-house                 # the show; full screen with sound when Chrome or Edge is there
make open-house ARGS=--both     # one round in English, the next one in Urdu
make open-house ARGS=--urdu     # always in Urdu
make open-house ARGS=--hands    # two visitors decide, with the keys A and L
make open-house ARGS=--touch    # the version that visitors play themselves
make open-house ARGS=--tour     # the older realistic city, with camera flights
make open-house ARGS=--day      # the oldest show: one day, seven attacks one after the other
```

Or open http://localhost:3001/city/ by hand and press F for full screen. With Safari only, `make
open-house` opens a normal window, so press F there too. That key also starts the sound, because
browsers allow no sound before the first key.

No Docker on the stall laptop? Copy the folder `web/console/city` to it and open `index.html` by
double click. On Windows, with the folder at `C:\city`, this line in the Command Prompt starts Edge
in full screen with sound. Alt+F4 closes it. We have not tried it on a Windows laptop yet, so test
it before the day.

```
start msedge --kiosk "file:///C:/city/index.html" --edge-kiosk-type=fullscreen --autoplay-policy=no-user-gesture-required --no-first-run --user-data-dir="%TEMP%\vyrex-city"
```

On the Mac we built it on, the show ran at 60 pictures a second at 1920 x 1080 with sound, measured in
five parts of the round on 26 December 2026. A long run of 64 minutes on the same Mac kept about 60
pictures a second, with no error and steady memory. The stall laptop is another computer, so let the
show play there for an hour before the day.

The page also ran without an error in the engine of Safari, in a short test of four parts. It has
not been tried on Windows or on a computer with a weak graphics chip. When a computer is too slow,
the page makes its own picture lighter, and better again when things have been calm for a while.

## Let two visitors decide

With `ARGS=--hands`, or after the key H, the show asks two visitors for help. When two people have to decide,
the line "Two visitors: press A and L" appears. A is the first person and L the second. The figure of light
raises its hand at the moment when the visitor presses.

- When only one of them presses, nothing is stopped. The show says "One yes is not enough. Who is the second?"
- When both press, the tower stops the attack and the show says "You two did that".
- When nobody presses for 7 seconds, or the second yes does not come within 5 seconds, the show decides by itself and goes on. It can
  never get stuck.

Any keyboard works. Two large USB buttons that send the letters A and L would be better for a stall, but we have not
tried any. Without this mode the show runs exactly as before, and A and L still count when somebody presses them. For
both languages use `ARGS="--hands --both"`.

## How to read the picture

While an attack is explained, only the title and its lines are on the screen. The legend, the map, the
numbers and the newest alerts come back when the whole city is in the picture. Then the attacked places carry a name. Its colour tells you how far that
attack is, and the legend at the top left says the same.

| Name | Meaning |
|---|---|
| Red | The attack is running |
| Gold | VYREX has found it and looks closer |
| Gold with two circles | VYREX asks two people. A circle fills up with every yes |
| Blue with a tick | Two people said yes, and the attack is stopped |

Places without a name are quiet. The round map at the top left shows all twelve places, with the attacks
in red, and the small white arrow is the camera. When VYREX looks closer, the picture turns dark blue with thin lines,
like a drawing of the city, and the infected computers glow red. Eight of the twelve attacks put the light out in their
streets and the cars there stop. The other four (password guessing, quiet thief, fake messages, data theft) break nothing
that you could see from outside, so the light stays on.

The numbers at the top count alerts, attacks and stops. The newest alerts are at the bottom right.
At the bottom left the show explains the attack that you see. While one attack is explained no new one
starts. There are never more than three at the same time, and that many only come together on the wall of
cameras, just after it and in the finale.

A small line under the text says how the real VYREX does this, for visitors who know the field. For
fake messages it says what VYREX does not do: it does not read e-mail.

## Behind VYREX

This part is for the question "and what does your project do?". It follows one alarm upwards, and the key I
opens it at any time.

| Floor | What it shows | What it stands for |
|---|---|---|
| 1 | Ten tools, each as a small machine that does its job | Wazuh, Suricata, Zeek, Trivy, Nuclei, MISP, OpenCTI, Sigma, osquery and Falco. Falco is optional in our setup |
| 2 | Three red alarms fly together and become one gold point | Our own agent, MISP and Sigma report the same connection, so VYREX makes one story of it |
| 3 | Eight columns that add up to 81 of 100 | The parts of the risk score, with the numbers of finding 9206 in our test data |
| 4 | Five helpers bring pages to one AI, and every line of its report is tied to a page | Five fixed database searches and one local model that has to name its proof |
| 5 | The console, and two people who raise a hand | Real pictures of our console, taken with test data. The show says so above the screens |

The names of the tools are written as text. We do not show their logos. The one view (key V) leaves this part out,
because its camera stays in one place.

## One round

| Part | What you see | Length |
|---|---|---|
| Opening | The title, and the planet comes closer | 9 s |
| Attacks come from everywhere | The whole city and the first attack | 7 s |
| A city that never sleeps | A ride through the streets | 10 s |
| Ransomware | A giant octopus squeezes the bank and puts locks on it. In the end it lets go | 26 s |
| Password guessing | Thousands of keys fly at one lock | 26 s |
| Trojan horse | A present on wheels with something inside | 25 s |
| Quiet thief | A ghost opens a file that VYREX put there as bait | 25 s |
| Thousands of alerts | VYREX joins what belongs together | 11 s |
| Behind VYREX | One alarm on its way from the ten tools to the console | 51 s |
| Twelve cameras | All twelve places at once on a wall of pictures | 16 s |
| Sunrise | A flight round the city | 9 s |
| Worm | It breaks through the street and goes from computer to computer | 26 s |
| Hacked website | A skull over the web server | 23 s |
| Fake messages | A hook with a message on it | 27 s |
| Data theft | A black hole pulls the records out of the hospital. In the end it runs backwards and they fly home | 25 s |
| Evening | A flight round the city | 8 s |
| Remote control | A hand moves buildings on strings, until the strings are cut | 24 s |
| Stolen power | A hidden program makes digital money | 25 s |
| Deleted traces | The pages of the logbook are wiped away | 25 s |
| Hidden program | An eye under a normal building | 26 s |
| Finale | Storm, no internet, a dark city, twelve attacks in a chain, two yeses for each. The sun rises, and it starts again | 64 s |

## Keys for the team

Visitors need none of these. Move the mouse and the list appears at the bottom of the screen.

| Key | What it does |
|---|---|
| F | Full screen |
| M | Sound on or off |
| U | English or Urdu |
| + and - | Louder or quieter |
| 1 to 9 | Go to an attack: 1 ransomware, 2 password guessing, 3 Trojan horse, 4 quiet thief, 5 worm, 6 hacked website, 7 fake messages, 8 data theft, 9 remote control |
| I | Show what is behind VYREX |
| 0 | Start the round again |
| Space, arrows | Next part, or back |
| H | Two visitors decide with A and L. H again switches it off |
| V | One view of the whole city, without camera flights. V again flies on. `?one` at the end of the address starts like that |
| C | The older realistic city, which still has the older sound |
| P | The touch version |

The finale is the best part for judges: press 0 and then the left arrow.

With headphones or good speakers the sounds come from the side where they happen.

## The touch version

`/city/play.html` is the smaller city in which visitors do something: five stories, a game of seven
rounds with a score, and the live view of the running system, marked "Live from VYREX".

| Key | Button | What happens | Time when nobody hesitates |
|---|---|---|---|
| 1 | The stolen password | One person believes a fake message, and the thief signs in at 3 am | 1 min 35 s |
| 2 | The open window | Hundreds of old programs. Which one has to be fixed first? | 1 min |
| 3 | The locked files | Ransomware spreads while the visitors decide. Slow visitors lose more buildings | 45 s |
| 4 | The golden house | A quiet thief opens a file that VYREX put there as bait | 1 min 10 s |
| 5 | Cut the internet | The visitor breaks the bridge, and the tower stays on | 35 s |
| 6 | Find the real attack | A game of seven rounds with a score and a list of the best players today | 1.5 min |

Other keys: Space goes on, Escape goes back to the menu, U changes between English and Urdu,
M is sound, V is a spoken voice, F is full screen. Drag to look around and scroll to zoom.

In stories 1 to 4 two people each hold a button (A and L on the keyboard, or two fingers on a
touch screen). This is the best moment of the show, because it is the rule VYREX really follows:
the person who asks for an action can never be the only one who approves it. If you are alone,
press one button and ask the visitor to press the other.

When nobody touches the screen, the show plays the five stories in turn by itself. It never
stops at a question.

## Who does what at the stall

- The big screen runs the show by itself. Nobody has to stand at the keyboard.
- One person stands beside it and answers questions.
- One person sits at a second laptop with the real console and the touch version, for people who
  want to try something and for teachers, judges and companies.

## What to say

To a family (30 seconds): "Every building is a computer, and every giant is an attack. A real attack makes
no noise and nobody sees it, so we made it visible. VYREX sees the small signs, joins them together and
explains what is happening. But it is not allowed to act alone. Two people have to say yes. Watch the two figures."

To a student: let them play the game in the touch version. Then ask: "That was 41 alarms. A
security team gets them all day. How would you decide which one to open first?"

To somebody who asks how one attack works: press its number. The camera flies there.

To somebody who asks what you built: press I and let the five floors run. It takes 51 seconds and ends at the console.

To a judge or a company: press I, then 0 and the left arrow for the finale, then open the live view in the touch version.
Say: "That was a simulation. This is our running system. Every light is one open finding, and these five are the
ones it wants us to start with." Click a finding to open it in the console.

## Questions people ask

**Is this real?** The city is a simulation that explains the idea. The live view and the console
show the running system.

**Are those real computers in the live view?** Be exact here. They are the computers in our
VYREX database. Some are our own lab machines, and some come from saved scan results that we
loaded for the demonstration. After the lab work this will be the lab network.

**Are the pictures of the console real?** Yes, they were taken from our running console on 29 August 2026, with test data. The three pictures are saved in the
show, so they do not move and do not change when the running system changes.

**Does it really work without the internet?** Yes. We captured the traffic of all 14 containers
during a restart and for 60 minutes after it on 25 December 2026, and none contacted an outside
address (D-079). You can pull the cable out at the stall and carry on.

**Does VYREX close off a computer by itself?** No. Two different people have to approve, and the
command is signed.

**Does it catch every attack?** No system does. The measured results and their limits are in
[RISK-VALIDATION.md](RISK-VALIDATION.md) and [VALIDATION-ATTACK-SIM.md](VALIDATION-ATTACK-SIM.md).
Do not quote a number from memory.

**Who made the 3D world and the music?** We did, without a game engine or any library. It is WebGL written for
this project, and the music is computed while it plays, so there is nothing to download.

## The day before

1. Run the show once on the stall laptop with the stall screen, at the size it will have.
2. Ask somebody who has never seen it to watch one whole round. Watch where they stop reading.
3. Let a native speaker read the Urdu texts in `web/console/city/js/world/words.js` (the show) and in
   `web/console/city/js/words.js` (the touch version).
4. Switch off notifications, updates and the screen saver, and plug in the charger. `make open-house`
   keeps a Mac awake for as long as it runs, and opens the browser again if it crashes (Chrome, Edge).
   It cannot help against an empty battery: at 3% our Mac went to sleep in the middle of a test.
   The launcher warns when the charger is not connected.
5. Copy the folder `web/console/city` and the film to a USB stick. The film is the fallback when
   the laptop fails. It still shows an earlier version of the city.

## If something goes wrong

- The page is black or says WebGL 2 is missing: use Chrome, Edge, Firefox or Safari 15 or later
  and switch on hardware acceleration in the browser settings.
- It is slow: close other programs and plug in the charger. `?q=3` at the end of the address
  forces a lighter picture (0 is the best, 4 the lightest).
- No sound: press any key once. Browsers allow no sound before the first key.
- One part of the show breaks: it goes on with the next part by itself. To start again, press 0.
- The link to the live view is missing: the console or the API is not running.
- The list of best players has to be emptied: it is kept per browser and starts new every day.

A test makes sure that the whole picture never flashes more than three times in a second, but small
lights flicker and there is lightning. The show was not tested against a standard for people with
photosensitive epilepsy. Put a small note at the stall, and tell a visitor who asks.

## For developers

The code is in `web/console/city`, without any library or download.

- The show: `index.html`, `world.css` and `js/world/`. `gl.js` draws, `planet.js` is the plan of the city and
  its buildings, `titans.js` has the twelve giants, `shots.js` the places of the camera, `music.js` computes the
  sound, `words.js` has the texts and `show.js` runs everything. `inside.js` has the five floors behind VYREX, and
  `screens.js` holds the three console pictures as data. When the console looks different one day, make new pictures of
  the same three pages and replace them there. How many attacks may run at once is the first
  number in each call of `crowd()` in `show.js`.
- The realistic city: `real.html`, `big.css` and `js/big/`. `engine.js` draws, `town.js` is the plan of the
  city in metres, `life.js` has the light of the day, the traffic and the people, and `score.js`
  computes the music. `now.js` has the twelve attacks and `now-words.js` their texts. `whole.js` shows
  them from one place, with the names and the round windows. Without it, `now.js` is the version with
  camera flights. `day.js` is the older show with its texts in `words.js`, and the other two build on it.
- The touch version: `play.html`, `city.css` and the files directly in `js/`. `world.js` is its town,
  `show.js` has the stories and the game, and `twin.js` is the live view. `engine.js`, `world.js`
  and `fx.js` are used by both.

`?tour` opens the realistic city with camera flights and `?day` the oldest show, and `?scene=kraken` starts it at an attack. The names there are short
words: horse (Trojan), worm, army (password guessing), kraken (ransomware), ship (stolen data), spider
(quiet thief), hook (phishing) and all (the finale). After a change, raise `?v=` in the page, run the
four tests and rebuild the console:

```bash
node web/console/tests/world.test.js
node web/console/tests/city-now.test.js
node web/console/tests/city-day.test.js
node web/console/tests/city.test.js
```

The first test plays whole rounds of the planet in English, in Urdu and in one view. It checks that no part
breaks, that there are never more than three attacks at once, that nothing is stopped before two people said yes, that the camera stands still and shows the attacker, the tower and
both people when they do, with the attacker between them, that the ten tools and the 81 points are complete, that no name stands behind the text, that the light comes back after every attack, that one visitor alone can never stop anything,
that the explained attacker is in the picture, that the camera never jumps, turns too fast or flies through a
house, that "Simulation" stays on the screen, that the picture does not flash too often and that every note
fits the music. The other three are for the older versions. The second test plays two whole rounds of the one view and two of the version with camera flights, with
nobody touching anything. It checks that no part breaks, that at least nine attacks run at once outside
the finale, that nothing is closed off before two people said yes to that attack, that "Simulation" stays
on the screen, that the picture does not flash too often and that nothing piles up from round to round.
For the one view it also checks that the camera never jumps, that all twelve names stay in the picture
and do not cover each other, and that a window only opens where VYREX looks. The third test does the
same for the oldest show. The fourth plays the five stories to the end in both languages and checks that
the live view never invents data. See
D-080 and D-081 for the decisions behind them.
