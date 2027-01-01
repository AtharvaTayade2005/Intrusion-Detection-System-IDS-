# IDS from step 3 to now

![Two rules reading the same Event](./pipeline-step-3-to-now.png)

What was built from step 3 up to step 4, Task 3: the ARP spoofing rule and the SQL injection rule, side by side.

- **Type:** a top-to-bottom flowchart with two lanes, because both rules read the same `Event` but work in different ways.
- **Colours:** grey = data and output, purple = capture and parse, yellow = rules, red = alerts and storage.
- **Left out:** port scan detection (step 2). The full picture is in `pipeline-steps-1-to-3.md`.
- **Source:** edit `pipeline-step-3-to-now.svg` directly. It was drawn on the laptop; nothing was sent to an online renderer.
