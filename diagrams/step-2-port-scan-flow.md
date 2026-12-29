# IDS step 2: how a packet becomes an alert

![IDS step 2 port scan flow](./step-2-port-scan-flow.png)

Follows one packet through the port scan rule, alert merging and storage. Parts added in step 2 are marked NEW.

- **Type:** a top-to-bottom flowchart, because step 2 is a set of yes/no decisions. The files and their links are in `step-1-file-map.svg`.
- **Colours:** blue = capture, purple = parse, yellow = detection rule, red = alerts, teal = storage, grey = everything else.
- **Key point:** dropped packets never reach a rule, so the capture side reports them. Both paths meet at `Alerts.add()`.
- **Source:** edit `step-2-port-scan-flow.svg` directly. It was drawn on the laptop; nothing was sent to an online renderer.
