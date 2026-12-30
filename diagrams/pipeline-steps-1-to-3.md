# IDS pipeline after step 3

![IDS pipeline from packet to alert](./pipeline-steps-1-to-3.png)

The path of one packet through all the code written in steps 1 to 3, from the network to the alert.

- **Type:** a top-to-bottom flowchart, because every packet takes the same route in the same order.
- **Colours:** grey = input, data and output, purple = capture and parse, yellow = rules and settings, red = alerts and storage.
- **Key point:** rules read only the `Event`, so a new rule can be added without changing capture, parsing or storage.
- **Red line on the left:** missed packets are reported by the capture code itself, so that alert does not pass through a rule.
- **Left out:** the Docker lab and the tests, because packets do not pass through them on a normal run.
- **Source:** edit `pipeline-steps-1-to-3.svg` directly. It was drawn on the laptop; nothing was sent to an online renderer.
