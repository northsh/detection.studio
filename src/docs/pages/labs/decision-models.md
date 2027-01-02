---
icon: ai
title: Decision models
description: Use a decision model to pick the next control in a screen test, with Perplexity Guardian 1 Decider on OpenRouter as the recommended model.
---

Some attacks run only in a graphical interface. A test that drives a desktop needs to read the screen and choose what to click. Decision models are starting to be good at that job.

A decision model does not write a reply. It returns one of the answers the test lists, or a score, after reading the state it receives, which can be visible labels, JSON or an image of the window.

The runner follows the answer and checks the resulting screen. If the model returns something that is not on the list, the run stops before it can do more harm.

## Recommended model

[Perplexity Guardian 1 Decider](https://openrouter.ai/perplexity/guardian-1-decider) on OpenRouter is the recommended model for screen tests.

| It reads | It returns |
| --- | --- |
| Text, JSON or an image of the screen | One of the choices the test lists |

Its answers are short enough to log and compare, so a wrong pick is easy to see afterwards.

## Test the model first

A model that picks controls gets some of them wrong. Before it drives a new kind of screen, run it on a harmless paste-and-run page, a fake sign-in and an unsigned app, and check that its answers match the labels and controls each test asks for.

When the model is out of quota, or when it returns an answer that is not on the list, stop the run and report it.

<Cards>
<Card href="/docs/labs/tests">Write a test that can prove a rule wrong.</Card>
<Card href="/docs/labs/results">Read what a recorded match does and doesn't show.</Card>
</Cards>
