# Design: the chart room

SharkHook is open for hours beside the app under test. It should feel like a sea chart: calm paper, thin lines, and
strong colour only where it warns you of something.

## Rules

1. **Orange means "waiting for you".** Held requests and messages, and nothing else. When holding is on, the line
   under the toolbar turns orange, so you never wonder why an app hangs.
2. **Colour helps you find your place.** Each tool has its own: Proxy teal, Repeater blue, Intruder yellow, Decoder
   magenta, Comparer green, Parameters violet. Map, which reads the Proxy's flows, shares its teal. In traffic, header
   names, methods, statuses and values are told apart by colour. Teal is what you can act on or have chosen. Green,
   blue, yellow and red are also results. Colour is never the only sign: there is always a word, a number or an icon
   with it.
3. **Captured bytes are monospace; our own words are not.** You can always tell which is which.
4. **Nothing moves unless something happened.** Then it moves for 120 to 250 ms and stops. No frame is drawn while
   the window is idle, apart from a blinking text cursor or a spinner.
5. **Plain, warm sentences.** An error says what happened, then what to do. Sentence case everywhere.

## Colour

Two themes, both in `src/gui/theme.rs`. The system decides which, unless you pick one.

| Role | Night watch (dark) | Chart paper (light) |
|---|---|---|
| Window, panel | `#0F1519` `#151D22` | `#ECE7DA` `#F7F4EA` |
| Raised, sunken, line | `#1E282E` `#0B1013` `#2A363D` | `#FFFDF6` `#FFFEFA` `#D3CBB7` |
| Text, quiet text | `#E3E9E6` `#9DADB0` | `#1C2B33` `#50616A` |
| Accent (teal) | `#6FD3C1` | `#0A666B` |
| Held (buoy orange) | `#FFA24C` | `#9C4400` |

Every text colour has a contrast of at least 4.5 to 1 on every surface; a unit test checks this.

## Type

- **Atkinson Hyperlegible Next** for the window, **Atkinson Hyperlegible Mono** for traffic. They were drawn by the
  Braille Institute so that `0 O`, `1 l I` and `5 S` cannot be mixed up, which is what reading tokens needs.
- 20 for titles, 14 for text, 13 for traffic, 12 for notes. Weight 650 for titles and buttons.
- **Phosphor** (regular) for every icon.

The embedded fonts are cut down to Latin; `scripts/fonts.sh` makes them. Other scripts come from the system's fonts.
Licences are beside the fonts in `assets/fonts`.

## Space and shape

Steps of 4. Rows are 28 high, controls 32. Corners are 6, dialogs 12. Panels are separated by lines, not shadows; only
things that float (menus, dialogs, notices) cast one.

## Layout

| Window width | Layout |
|---|---|
| 1380 and up | Flows above the chosen one, its request beside its response. Toolbar buttons have words |
| 1000 to 1380 | The same, with icons for the buttons at the top right |
| below 1000 | One at a time: a flow opens over the list, Esc goes back. The toolbar folds into a menu |

Widths are in points, so a 1920 pixel screen at 2x counts as 960. Table columns leave in this order when there is no
room: note, type, time, number. What they said moves into the cells that stay.

## Motion

| What | How long |
|---|---|
| Hover, switches, tabs | 120 ms |
| Dialogs, notices | 180 ms: fade in and rise 12 points |
| Panels | 180 ms slide |
| New flow | 240 ms fade in |
| Something is held | the notice pulses three times, then stays still |
