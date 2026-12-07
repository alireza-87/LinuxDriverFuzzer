# vdevgen: fuzz-source helper + slot for LLM-generated device models.
# gen/meson.build is rewritten by the orchestrator for every build; it lists
# the generated device sources (normally exactly one).
system_ss.add(files('vdevgen-fuzz.c', 'vdevgen-snap.c', 'vdevgen-sdio.c'))
subdir('gen')
