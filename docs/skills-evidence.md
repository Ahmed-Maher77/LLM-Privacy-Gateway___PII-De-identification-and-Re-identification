# CDP evidence map

This repository covers part C only.

| Part ID | Status | Evidence | Commands / report |
| --- | --- | --- | --- |
| S37-P1 | Partly covered: the profiling script, measured report, stage statistics, bottleneck identification, and real Ollama run are missing. | [README.md](../README.md#stage-profiling); the applicable variant is expected under `05-python-presidio-bert-qwen-gateway`, whose submodule is not initialized. | `git submodule update --init 05-python-presidio-bert-qwen-gateway` did not complete in this environment. No profile command or report can honestly be provided. |

The parent repo tracks implementation variants as submodules. The checkout had
empty submodule worktrees. Initialization stalled while attempting to clone
the root GitHub repository for each submodule, so the stage-timed pipeline
could not be inspected or run. An Ollama model and connectivity also could not
be verified. No measurements were fabricated.
