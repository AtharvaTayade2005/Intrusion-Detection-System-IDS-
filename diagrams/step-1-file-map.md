# IDS step 1: file map

![IDS step 1 file map](./step-1-file-map.png)

What each file does, how the files connect, and which part of step 1 (lab, capture, parse, replay) each one covers.

- **Type:** a top-to-bottom component map, because the question is about files and their links. A sequence diagram would show the order but hide the lab, tests and guides.
- **Colours:** orange = lab, blue = capture and replay, purple = parse, green = tests, grey = everything else.
- **Key point:** `capture.py` and `parse.py` never call each other. `__main__.py` passes packets between them.
- **Source:** edit `step-1-file-map.svg` directly. It was drawn on the laptop; nothing was sent to an online renderer.
