# Practice samples

Small programs with planted flaws, used to measure the scanners. Never deploy them.
`scripts/make_samples.py` copies them to `data/samples` and fills in fake secrets there,
so no secret-shaped text is ever committed. The answer key is in `answer-key/`, which
scanners are never given.
