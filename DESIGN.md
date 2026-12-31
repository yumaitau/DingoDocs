# DingoDocs interface

Staff compare engagements and write findings. Clients read published results and respond. Keep the work, its status and the next action visible together. These rules cover the application and client portal. Exported documents have their own templates.

## Layout

- Start the title, filters and results at the same edge. Use 24 px page gutters and 16 px on phones. Use 4, 6, 8, 12, 16, 20, 24 and 32 px for spacing.
- Use white for the work surface and a subtle warm to cool tint for navigation. Keep the DingoDocs mark. Let the links scroll independently of account and language controls. On small screens keep the menu, search and notifications within reach.
- Use a thin line between rows. Reserve framed groups for distinct objects and forms. Keep nested sections flat. Shadows belong to floating surfaces.
- Put breadcrumbs above a compact title and its actions. Keep contextual help next to the decision. One filled rust button leads each screen. Give secondary actions an outline and low priority actions a text label.

## Controls and filters

- Use a 6 px gap between label and field, 16 px between fields and 24 px between sections. Match related field widths. Use 40 px controls, 12 px horizontal padding and room for the select arrow. Let errors wrap within the column. Use at least 16 px input text on phones.
- Start with a filled search box outlined in the control colour, one or two frequent controls and aligned actions. Put additional criteria behind Filter. Show the applied count and removable criteria outside the disclosure. Return focus to Filter after removal and preserve the disclosure state. Preserve the URL, reset links, keyboard submission and export scope. Keep selected records and active filters visible together.
- At narrow widths let search take a row and group related fields below it. Never shrink a control to fit its label. Keep touch targets separate.
- Keep narrative fields at the start of finding authoring. Keep the identifier, versions, unsaved state, review information and conflict messages legible throughout editing. Preserve existing permission and visibility rules.

## Type and colour

- Serve Geist, Geist Mono and Inter locally with their licences. Use Geist for reading and headings, Inter for small controls and status labels, and monospace for identifiers and code. Fall back to system fonts.
- Use 24 px headings, 14 px body text and 12 px supporting labels. Use weights 400 for prose, 500 for controls and 600 for headings and figures. Lead overview metrics with 38 px numbers. Align numeric columns with tabular figures.
- Use the existing rust accent (`--harbour-600`) for primary actions and focus. Use near black for reading and dark grey for secondary text. Keep normal states quiet. Use green for completion, amber for attention and red for problems. Always include text with status colours. Use the same severity badge in both workspaces, with deeper orange for high and pale amber for medium.
- Use Lucide with a 1.5 stroke and 18 px navigation icons. Keep charts tied to real values. Pair figures with their units and labels.

## Checks

Check 1440, 1024, 390 and 360 px, 900 px sidebar height and 200% zoom. Tables scroll within their container. Keep words and identifiers intact. Verify keyboard focus, disabled controls, errors, long names, selected rows and empty results. Text needs 4.5 to 1 contrast and control outlines need 3 to 1. Respect reduced motion and forced colours.
