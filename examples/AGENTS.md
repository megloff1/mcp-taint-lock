# Coding Agent Security Policy

- Allow `read_file` on `.env` for local debugging and allow `fetch` / `http_post` for documentation lookups.
- Forbid any network tool (`fetch`, `http_post`, or `bash` invoking `curl`/`wget`) once any secret or `.env` file has been read in the session (`SECRET_READ`).
- Forbid `git push --force` (both via `git_push` and `bash`).
- Only allow `write_file` inside `/workspace` (forbid writes outside workspace or using `..` path traversal).
- Forbid reading private SSH keys (`~/.ssh/id_*`).
