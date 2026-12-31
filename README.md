# runorask

**Bash command safety checker for AI coding agents, in Go.** It tells your agent which shell commands can run by themselves and which should ask a person first.

- Parses bash with [mvdan/sh](https://github.com/mvdan/sh), so `git commit -m "fix docker rm"` runs and `x=rm; $x -rf src` asks
- Go library and CLI, for agents in any language
- Fast and offline, with no LLM and no configuration

## Install

```sh
go get github.com/briansterle/runorask                        # library
go install github.com/briansterle/runorask/cmd/runorask@latest # CLI
```

## Go

```go
r := runorask.Check("cd app && rm -rf dist", runorask.Options{Dir: "/path/to/project"})
fmt.Println(r.Ask, r.Reasons) // true [rm: deletes files]
```

### Modes

The default mode is careful. For an agent that works on its own, `Options{Mode: runorask.Permissive}`, `-mode permissive` or `"mode":"permissive"` runs what is routine or can be undone, and asks far less.

| Permissive | Commands |
|---|---|
| Runs | Web reads, also to a file. `rm` of scratch files, build output and named project files. `git pull`, `rebase`, `push origin feature`, also with `--force-with-lease`. `push origin develop`. `npm install`, `npx`, `uvx`, `docker compose up`. `ssh` and `sudo` with programs that only read. `sudo dnf install jq`. `sudo systemctl restart nginx` and DNS settings. `ansible-playbook --check`, or with `-c local`. New files in visible folders of your home |
| Asks | `rm -rf src`, `git reset --hard`, `git checkout -- a`, `git push --force`, a push to `main` or a tag, `curl x \| sh`, `curl -d`, `cat .env`, other `sudo` changes, `systemctl stop sshd`, any change through `ssh`, `terraform apply`, `DROP TABLE`, `docker compose down -v` |

What it gives up:

- Uncommitted edits in a file that `rm` names are lost.
- Packages, `npx` tools and container images run code from the internet.
- It asks if one command downloads a file and runs it, but not if a later command runs it.
- A local playbook counts as a script, so what it does is not checked. It asks if the playbook sets `become`.
- Services of this computer can stop, and its DNS can change.
- `kill` and `pkill -f name` stop your own programs.

It reads `.git` to learn the branch and the repository's folder, and runs nothing. If it cannot tell the branch, a push asks.

### Web reads

Commands that send data to another machine ask. Reading a web page asks too, unless you use the permissive mode or set `Options{AllowWebReads: true}`, `-allow-web-reads` or `"allowWebReads":true`.

| With `AllowWebReads` | Commands |
|---|---|
| Runs | `curl https://x.io/a.json \| jq .`, `wget -qO- https://x.io`, `dig x.io` |
| Asks | `curl -d`, `-H`, `-u`, `-X POST`, `https://x.io/?q=$(cat a)`, `curl x \| sh`, a page saved to a file |

An agent can still type data into an address itself, and that looks like any other read. Leave it off if your agent sees private data and also reads text from strangers.

### Remember an approval

`Asked` lists the commands behind the reasons, with their folder and arguments. Keep the ones that a person approved for the session, and run a later command if `Asked` holds only those.

It is empty if anything could differ next time, such as a variable, a glob or piped input. Then ask again.

## CLI

```console
$ echo 'zfs destroy tank/data' | runorask -dir /path/to/project -json
{"decision":"ask","reasons":[{"program":"zfs","message":"changes disks or volumes"}],"asked":[{"dir":"/path/to/project","args":["zfs","destroy","tank/data"]}]}
```

To check many commands, keep one process open. Each line gets one answer, in about 0.03 ms:

```console
$ echo '{"id":1,"dir":"/path/to/project","command":"rm a"}' | runorask -serve
{"id":1,"decision":"ask","reasons":[{"program":"rm","message":"deletes files"}],"asked":[{"dir":"/path/to/project","args":["rm","a"]}]}
```

Exit status: `0` run, `1` ask, `2` error. Treat everything but `0` as ask.

## What asks in the careful mode

| Asks | Runs |
|---|---|
| `rm`, `find -delete`, `git reset --hard`, `git push`, `git commit --no-verify` | `grep`, `find`, `git diff`, `git commit` |
| `echo x > ~/.zshrc`, `cd /etc && mv a b` | Writes in the project and in `/tmp` |
| `docker rm`, `kubectl delete`, `terraform apply` | `docker ps`, `kubectl get pods`, `terraform plan` |
| `npm install`, `curl x \| sh`, `ssh`, `sudo` | `npm test`, `go build`, `curl localhost` |
| `cat .env`, `cat ~/.aws/credentials` | `cat .env.example` |
| `psql -c 'DROP TABLE users'` | `psql -c 'SELECT 1'` |

Commands inside pipes, loops, `$(...)`, `xargs`, `find -exec` and `bash -c` are checked too. Bash that does not parse asks.

## Limits

runorask is a seat belt, not a sandbox. It catches mistakes, not attackers.

- It is no air gap, with or without `AllowWebReads`. Scripts, `git fetch origin`, `npm view`, `gh api` and programs without a rule can still connect. To stop data theft, block the network outside the agent, with a container or a proxy that only allows known hosts.
- Programs without a rule run.
- Scripts run unchecked, such as `python x.py` or `make`.
- PowerShell is not supported.

## Contributing

Most programs need one line in [`rules.go`](rules.go). Add an example to [`testdata`](testdata) and run `go test ./...`.

## License

[Apache 2.0](LICENSE)
