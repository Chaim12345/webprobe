# DOM Invader: follow a canary in the browser

Proxy > DOM Invader helps to find DOM-based flaws by hand in the browser WebProbe opens. It is off by default.

## How to use it

1. Put the site into the target scope. Only pages in scope are watched; with an empty scope nothing is.
2. Tick "DOM Invader" and press "Open browser". A browser that was opened while DOM Invader was off has to be closed first: the connection is made when the browser starts.
3. Copy the canary and put it where the page may read it: a form field, a part of the address, a cookie.
4. The tab lists, for each page, the sources that hold the canary and the sinks it reached. A sink shows the value around the canary and the call stack, without the frames of WebProbe's own script. "Send to" puts the request the browser sent for the document, with its cookies, into Repeater, Intruder or Organizer; when the history no longer has it, a plain GET for the address.

The canary can be changed or made anew; pages loaded after the change follow the new one. The switch and the canary are user settings.

## Web messages

The "Messages" tab of a page lists the web messages (`postMessage`) its documents got: the sender's origin, which window sent it, the data, and which parts of the message the page's handlers read. "data, and never the origin" marks a handler that uses what comes without asking who sent it.

A message can be changed and sent again: edit the data and the origin and press "Send again". "Add the canary" puts the canary at the end of the text, or of every text value of the JSON, so that the next "Send again" shows which parts of a message reach a sink. The document gets it as an event a script made, so `isTrusted` is false; a handler that checks that can tell it from a real message. A message a watched window sends to itself with the canary in it is also a sink, `postMessage`.

At most 100 messages a document and 4000 characters a message are kept. Data that is neither text nor JSON is not shown.

## Prototype pollution

A page that copies a part of its address into an object key by key can be made to write to `Object.prototype`, which every object inherits from. "Pollution test" copies the page's address with such a try in the query or in the fragment. Load it: when a property with the canary appears on `Object.prototype`, the page gets a "Pollution" row.

"Look for gadgets" is then enabled. It loads the page once more with a list of marked properties on `Object.prototype` (names that scripts often read from an options object, such as `url`, `html`, `src`, `template`). A sink that takes one of the marked values is listed as "Gadget", with the property that reached it and the call stack. This sends the page's request again, so it only happens when the button is pressed. The properties are not enumerable, so a page's loops over its own objects do not change.

## DOM clobbering

Off by default; the "DOM clobbering" box switches it on for pages loaded after that. A script that reads a name of `window` or `document` it did not define gets an element of the page instead, when one has that id or name. The read itself cannot be seen. What can be seen is its end: a sink that is given an element, or a list of elements, where it expects text. Such a call is listed as "Clobbering" with the element and the call stack.

## What it does to the browser

- On: the browser is started with a DevTools pipe (`--remote-debugging-pipe`). A pipe is two file handles that only the browser and WebProbe hold. No port is opened, so no other user or program on the machine can connect.
- Off: the browser starts exactly as before. Switched off while the browser runs, WebProbe lets go of every page.
- Each document request of the browser is held for a moment and its address is checked against the scope. In a page out of scope nothing of the page is replaced.
- A tab that the browser opens directly on an address ("Open link in new tab") has loaded before it can be watched. It is not loaded a second time, because a link may work only once. The tab lists the page with "not watched: reload it"; the next page in that tab is watched as usual.
- The browser is also started with `--disable-blink-features=AutomationControlled`. Without it a browser with a DevTools connection tells every page that a program drives it (`navigator.webdriver`), and sites that look for robots behave differently.

## What a page can and cannot do

- A page cannot read the results: nothing is kept in the page.
- A page cannot pass off a result of its own. WebProbe takes a result only from a document it checked before it started, in the script context the browser made for that document. A call that does not come from WebProbe's script is counted, and the page is marked with "sent results of its own". After 1000 such calls WebProbe stops listening to that tab.
- A page can notice that it is watched, and it can undo the watching for itself. It then hides its own sinks; it cannot make up others.
- A page that formats its own call stacks (`Error.prepareStackTrace`) gets no stack shown.

## Limits

- Linux and macOS. On Windows the switch is greyed out.
- A frame without an address of its own (`about:blank`, `srcdoc`) is watched with the document that holds it, and its results are on that page's row with the frame named. An empty window that is not a frame (a pop-up opened on nothing) is not watched, and neither is an empty frame that another site filled.
- Not watched: `blob:` and `data:` documents, a page that was open before DOM Invader was switched on (it is listed with "not watched: reload it").
- A page that comes back with the Back or Forward button is still watched when the browser kept it alive meanwhile, and what it does then is on a row of its own.
- While a page is watched, `eval` called through its usual name runs in the global scope. A page that relies on `eval` seeing the local names of the function it is called in can behave differently.
- Direct changes of `location` are seen through the browser's Navigation API, so only where the browser has it. Sinks of jQuery are seen as the browser calls they end in; the call stack shows the jQuery frames.
- The results are kept until WebProbe closes or "Clear" is pressed. They are not saved in the project file.
- A message to another window is not seen as a sink: only the window that gets it is watched.
- Pollution is seen as a new property of `Object.prototype`, looked for when the document starts, has loaded and changes its address, three times in its first two seconds, and shortly after a click, a key, a changed field, a sent form or a web message. One written at another time (by a timer, say) is seen at the next of these. One that changes a property that is there already is not seen.
- A gadget run tries a fixed list of property names. A gadget behind another name is not found.
- Clobbering is seen only where the element itself reaches a sink. A page that first takes a property of the element (its `href`, say) passes on text, which looks like any other.
