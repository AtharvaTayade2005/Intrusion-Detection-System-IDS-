# IDS step 3: ARP spoofing

![IDS step 3 ARP spoofing flow](./step-3-arp-spoof-flow.png)

The top shows the attack. The rest follows the false ARP message through the new rule. Parts added in step 3 are marked NEW.

- **Type:** a small network picture plus a top-to-bottom flowchart, because the rule only makes sense once the attack is clear.
- **Colours:** red = attack and alerts, purple = capture and parse, yellow = detection rule and its settings, grey = everything else.
- **Key point:** the router's MAC comes from `config.toml`, so no packet can change who the rule trusts.
- **Source:** edit `step-3-arp-spoof-flow.svg` directly. It was drawn on the laptop; nothing was sent to an online renderer.
