# The whole IDS so far: steps 1 to 5

![Packets become Events, four rules read them, alerts are printed and saved](./pipeline-steps-1-to-5.png)

The path of one packet through everything built by 1 January 2027, and which of the 8 steps are done.

- **Type:** a top-to-bottom flowchart, because every packet takes the same path. A sequence diagram would hide that all four rules read the same `Event`.
- **Colours:** grey = data and output, purple = capture and parse, yellow = rules, red = alerts and storage, green = settings and finished steps.
- **Right-hand arrow:** `SENSOR_OVERLOAD` skips the rules, because it is about missed packets, not about one packet.
- **Details of each rule:** `step-2-port-scan-flow.md`, `step-3-arp-spoof-flow.md`, `pipeline-step-3-to-now.md` (SQL) and `docs/step-5-plan.md`.
- **Source:** edit `pipeline-steps-1-to-5.svg` directly. It was drawn on the laptop; nothing was sent to an online renderer.
