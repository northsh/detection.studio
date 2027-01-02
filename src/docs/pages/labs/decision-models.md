---
icon: ai
title: Decision models
description: Use a decision model to pick the next control in a screen test, with Perplexity Guardian 1 Decider on OpenRouter as the recommended model.
---

Some attacks run only in a graphical interface. The test has to read the screen and decide what to click. Decision models are starting to be good at that job.

A decision model returns a choice, a score or a yes or no answer. It reads the screen as state, such as the visible labels or an image of the window, and picks from the answers the test lists. The runner then follows the choice and checks the result. An answer that is not on the list stops the run.

## Recommended model

[Perplexity Guardian 1 Decider](https://openrouter.ai/perplexity/guardian-1-decider) on OpenRouter is the recommended model for screen tests.

| It reads | It returns |
| --- | --- |
| Text, JSON or an image of the screen | One of the choices the test lists |

Its answers are short enough to log and compare, so a wrong pick shows up in the run without a second model reading the output.

## Test the model first

A model that picks controls can choose the wrong one. Before it drives a new kind of screen, try it on a harmless paste-and-run page, a fake sign-in and an unsigned app. Check that it reads the labels and picks the control the test asks for.

If the model is out of quota or returns an answer that is not on the list, stop the run and report it.

<Cards>
<Card href="/docs/labs/tests">Write a test that can prove a rule wrong.</Card>
<Card href="/docs/labs/results">Read what a recorded match does and doesn't show.</Card>
</Cards>
