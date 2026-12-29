# AITells

Vendored from [tbhb/vale-ai-tells](https://github.com/tbhb/vale-ai-tells) (MIT, see `LICENSE`),
`styles/ai-tells` at commit 51f646e3 (2026-10-11). The script-based rules were dropped because
they need the package's Tengo scripts.

Levels are set in `/.vale/docs.ini`, not here, so the files stay identical to upstream and can be
refreshed by copying them again. Rules whose words have a security meaning in these docs
(fires, benign, beacon, masquerading, blind spot, mint a token, survive a rename) are off.
