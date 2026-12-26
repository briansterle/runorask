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

### Web access

By default, runorask is strict about data leaving the machine. Known programs that contact an address of the command's choosing ask, because the address itself can carry data out. With `Options{Web: true}`, `-web` or `"web":true`, data may come in but not go out, so plain reads run.

| With `Web` | Commands |
|---|---|
| Runs | `curl https://x.io/a.json \| jq .`, `wget -qO- https://x.io`, `dig x.io` |
| Asks | `-d`, `-H`, `-u`, `-X POST`, `https://x.io/?q=$(cat a)`, `curl x \| sh`, a page saved to a file |

An agent can still type data into an address itself, and that looks like any other read. Keep the strict default if your agent sees private data and also reads text from strangers.

## CLI

```console
$ echo 'zfs destroy tank/data' | runorask -dir /path/to/project -json
{"decision":"ask","reasons":[{"program":"zfs","message":"changes disks or volumes"}]}
```

To check many commands, keep one process open. Each line gets one answer, in about 0.03 ms:

```console
$ echo '{"id":1,"dir":"/path/to/project","command":"rm a"}' | runorask -serve
{"id":1,"decision":"ask","reasons":[{"program":"rm","message":"deletes files"}]}
```

Exit status: `0` run, `1` ask, `2` error. Treat everything but `0` as ask.

## What asks

| Asks | Runs |
|---|---|
| `rm`, `find -delete`, `git reset --hard`, `git push` | `grep`, `find`, `git diff`, `git commit` |
| `echo x > ~/.zshrc`, `cd /etc && mv a b` | Writes in the project and in `/tmp` |
| `docker rm`, `kubectl delete`, `terraform apply` | `docker ps`, `kubectl get pods`, `terraform plan` |
| `npm install`, `curl x \| sh`, `ssh`, `sudo` | `npm test`, `go build`, `curl localhost` |
| `cat .env`, `cat ~/.aws/credentials` | `cat .env.example` |
| `psql -c 'DROP TABLE users'` | `psql -c 'SELECT 1'` |

Commands inside pipes, loops, `$(...)`, `xargs`, `find -exec` and `bash -c` are checked too. Bash that does not parse asks.

## Limits

runorask is a seat belt, not a sandbox. It catches mistakes, not attackers.

- It cannot stop data theft by itself. Scripts, `npm view`, `gh api` and programs without a rule can still reach the network. Block the network outside the agent, with a container or a proxy that only allows known hosts.
- Programs without a rule run.
- Scripts run unchecked, such as `python x.py` or `make`.
- PowerShell is not supported.

## Contributing

Most programs need one line in [`rules.go`](rules.go). Add an example to [`testdata`](testdata) and run `go test ./...`.

## License

[Apache 2.0](LICENSE)
