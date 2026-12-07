# Recorded blind predictions

Made after the pre-registration commit (`3d97a64`) and committed before any member of the frozen set was executed. Four fresh Claude Opus 5.5 (`claude-opus-5-5`) subagents, one per prompt.

Responses and parsed predictions were extracted from the subagent transcripts, not retyped. [`audit.json`](audit.json) lists every tool call: each predictor only read its own prompt file (chunks 1 and 3 in two parts) and replied once through the coding tool's reply channel. All four calls were accepted; none was repeated.
