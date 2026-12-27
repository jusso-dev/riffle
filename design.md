# Design: Riffle

The design system for the console, the reports and anything that carries the Riffle name. Read this before changing a screen. If a screen needs something new, add it here first.

## Character

Modern and minimal, in the register of an established security tool. Dense enough to work in all day, calm enough to read in a meeting. The people who use it are security analysts, privacy officers and assessors in Australian organisations.

## Logo

An R cut into layers of records, with one piece picked out. The files are in `docs/brand`.

- Use `riffle-logo.svg` on light backgrounds and `riffle-logo-on-dark.svg` on dark ones. `riffle-mark.svg` is for small spaces.
- Keep clear space around it equal to the height of one layer.
- Do not recolour it, tilt it, add a shadow, or put it in a box. The browser icon is the only version on a tile.
- In the console it is drawn by `Logo.tsx`, and in reports by `ExecutiveReport.cs`. The wordmark is outlined, so it needs no font.

## Colour

Every colour is a token in `frontend/src/tokens.css`. Components never hold a raw value.

- **River teal** is the brand: links, the selected item and the one main action on a screen. It never means risk.
- **Red, orange, yellow and grey** mean critical, high, medium and low. Red also means that anyone can reach something, and orange that someone outside the organisation can.
- **Green** means that nothing was found or something passed. It is never decoration.
- **Protective markings** use the colours the PSPF prefers (Release 2026, Table 4): red for TOP SECRET, salmon pink for SECRET, blue for PROTECTED, yellow for OFFICIAL: Sensitive and grey for OFFICIAL.
- A colour never carries meaning alone. A word is always beside it.

## Type

- IBM Plex Sans for everything, at weights 400, 500 and 600. IBM Plex Mono for commands, variables and masked values.
- Both are bundled, and each report carries Plex Sans inside the file. The console and reports never load anything from another server.
- Headings are upright, in sentence case, and say what the section holds. No small capitals and no labels above headings.
- Columns of numbers use tabular figures and align right.

## Less

- A badge marks an exception, such as an accepted risk or sample data. The normal state, a connector and a kind of data are plain text.
- Every figure and bar links to the items behind it. If there is nowhere to go, leave it out.
- The whole row opens an item, with an arrow at its end.
- Search and filters live in the address, so a view can be shared and survives a refresh.
- No decorative icons, no weight changes when something is selected, and one loading shape (`Skeleton`), which appears only when loading takes a moment.
- A long list is searched, sorted and sent a page at a time by the server (`useServerList`). It always says how many there are, and what is on the screen stays until the next answer arrives.

## Layout

- The side rail holds the logo, the workspace and grouped navigation. The top bar holds the name of the screen and its main action.
- One level of panel, with a hairline border and a 6 px radius. Never a panel inside a panel. Divide the inside with hairlines.
- `FilterBar` sits on the page above the table it acts on: search, then filters, then the order. On a phone the filters fold away.
- Every screen works from 320 px wide. Tables become stacked rows on a phone, and the access map gives way to the lists below it.

## Parts

Shared parts are in `frontend/src/components/ui.tsx`: `Section`, `Info`, `Notice`, `EmptyState`, `Skeleton`, `Marking`, `Mark`, `SeverityTag`, `Kinds` (with counts where someone is deciding what to do first), `Tag`, `Segments`, `Command`, `FilterBar`, `ConnectorFilter`, `Toggle`, `ShowMore`, `LoadProblem`, and the button, input and table styles. Use them before writing a new one.

- One filled button on a screen: the thing that screen is for. Run scan is filled only on the overview. Everything else is outlined or a link.
- Forms open when someone asks for them, unless there is nothing else to show.
- Controls are 36 px high with a 4 px radius. Buttons inside a row are 28 px high (`SMALL_BUTTON`).
- Focus shows at once as a 2 px ring and is never animated.
- Anything that scrolls is a `Scroller`, so it can be reached with the keyboard. A spoken name starts with the words on the button, so people who use their voice can say what they see.
- Hover changes colour over 150 ms. Nothing slides, bounces or fades in. Reduced motion is respected.

## Words

Plain Australian English, in sentences. Delete any text people can act without. An explanation that only some need goes in `Info`, behind a question mark, and never under a heading or a field. Say what happened and what to do next. Name things the way the reader would, never by their code. Everything has one name: a connector, a kind of data, a way in, a place or a status. The names are in `frontend/src/names.json`, which the console, the reports and the exports all read. Buttons say exactly what they do. State what could not be checked as clearly as what was found.
