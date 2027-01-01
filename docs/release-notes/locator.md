# Locator: one tab for what is in your items

The new tool tab **Locator** replaces the Search window. It searches the whole project, or what is below one address ("Where"), for one of five things:

| Kind | Finds |
|---|---|
| Text | a text or regular expression in requests, responses, issues and WebSocket messages, as the Search window did |
| Comments | HTML and script comments; without a term, all of them |
| Scripts | script references and inline scripts; without a term, all of them |
| References | responses that name or link to an address: `https://host/path`, `host/path` or `/path` |
| Parameters | request parameters by name, value or `name=value`, as sent and decoded: query, form, multipart, JSON (`user.id` or `id`), XML and cookies |

- The menus' *Find comments*, *Find scripts* and *Find references* open the Locator on the branch or item they were chosen on.
- A WebSocket message has a host and no path, so a "Where" with a path leaves the messages out.
- "+" puts another search beside the ones there are, up to 20.
- Pages found by a crawl are searched too. A page that is in the history as well is listed once.
- Comments, scripts, references and parameters list a finding once for each URL. They leave out the Scanner's own requests, whose payloads are not the site's; a text search has them.

The agent, API and MCP tool `history_search` takes the same kinds (`kind`) and address (`below`); without them it answers as before.

To go to a tab or an item by its name, use quick search. The Locator looks at what is in the items.

## Watch

Switch on **Watch** and the search goes on with new Proxy history items, WebSocket messages and site map items. When one matches, the Locator tab's name flashes and keeps a dot until you open the tab. When the tab is hidden, the magnifier has the dot. With *Animations* off in Settings > Appearance nothing flashes. This takes up to two seconds while the window is quiet, and up to ten while it is minimised.

- "Clear history" removes the matches that were in it. The watch goes on.
- When another project is opened, its items are searched and then watched.
- A search keeps up to 50,000 results; a watch that has them looks no further and says so.
- Repeater tabs and issues are searched but not watched, and an item that is changed later is not looked at again.
- A watch is not saved with the project: it ends when WebProbe is closed.

## What is different from before

- *Find references* in the history menu searched for the item's URL as text. It now finds links to it as well, relative ones included.
- *Find references* reads every response of a URL, not only the first.
- A finding is kept up to 1,000 characters. The whole script or comment is in the response shown below the results, and in an [export](locator-export.md).
