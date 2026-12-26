package runorask

// rule describes one program. A program without a rule runs.
type rule struct {
	ask    string   // asks with this message, unless one of runs matches
	runs   []string // the first words of commands that run
	asks   []danger // these always ask
	valued string   // options that take the next word as their value
	output string   // options whose value is a file that is written
	writes bool     // the plain arguments are files that are written
}

// danger matches the first words of a command, and one of the options if there are any.
type danger struct{ words, options, why string }

const (
	deletes  = "deletes files"
	installs = "installs or removes software"
	remote   = "reaches another machine"
	services = "changes a service or a setting of this computer"
	disks    = "changes disks or volumes"
	infra    = "changes infrastructure"
	stops    = "stops running programs"
	root     = "runs with more rights"
	reveals  = "prints secrets"
	database = "changes or deletes data"
	shares   = "changes something that other people see"
	loses    = "can lose work"
	setup    = "changes how git works here"
)

var aliases = map[string]string{
	"gsed": "sed", "gfind": "find", "gawk": "awk", "mawk": "awk", "nawk": "awk", "grm": "rm", "gcp": "cp", "gmv": "mv",
	"gsort": "sort", "gtar": "tar", "bsdtar": "tar", "gxargs": "xargs", "gdd": "dd", "zsh": "sh", "bash": "sh", "dash": "sh",
	"ksh": "sh", "fish": "sh", "podman": "docker", "nerdctl": "docker", "tofu": "terraform", "opentofu": "terraform", "mariadb": "mysql",
	"docker-compose": "compose", "podman-compose": "compose", "gmake": "make", "source": ".", "egrep": "grep", "fgrep": "grep",
	"bunx": "npx", "nodejs": "node", "pipx": "uvx", "apt-get": "apt", "ripgrep": "rg", "oc": "kubectl",
}

// namesOnly never show what is in a file.
var namesOnly = set("ls stat test [ echo printf basename dirname realpath readlink wc touch chmod which type find fd du true false : cd pushd mkdir tee cp mv ln install go pytest npm pnpm yarn bun make gofmt nc jq")

// always lists programs that ask whatever their arguments are.
var always = map[string]string{
	"rm unlink rmdir shred srm trash rimraf truncate del erase": deletes,
	"sudo su doas runas pkexec":                                 root,
	"ssh scp sftp ftp telnet socat rclone lftp mosh ngrok cloudflared smbclient snmpget snmpwalk snmpset sshpass ssh-copy-id autossh ansible ansible-pull ansible-console wsl": remote,
	"mkfs fdisk sfdisk gdisk sgdisk parted wipefs blkdiscard mkswap mdadm lvremove vgremove pvremove cryptsetup diskpart umount":                                               disks,
	"shutdown reboot halt poweroff init telinit": "stops this computer",
	"killall pkill xkill taskkill":               stops,
	"uvx":                                        "downloads and runs a program",
	"useradd userdel usermod groupadd groupdel passwd chpasswd visudo dscl setfacl": "changes who may do what",
	"osascript at batch cmd schtasks reg regedit icacls takeown netsh sc":           services,
	"dropdb dropuser": database,
	"op pass bw vault gopass keyring secret-tool": "reads or changes stored secrets",
	"mail sendmail mutt msmtp":                    "sends mail",
	"insmod rmmod modprobe kextload kextunload csrutil nvram bless grub-install update-grub setenforce firewall-cmd": services,
}

var rules = map[string]rule{
	"tee":   {writes: true},
	"touch": {writes: true, valued: "-r -t -d -A --reference --date"},
	"mkdir": {writes: true, valued: "-m --mode"},
	"sort": {
		valued: "-k -t -S -T -o --key --field-separator --buffer-size --temporary-directory --output", output: "-o --output",
		asks: []danger{{"", "--compress-program", "runs another program"}},
	},
	"tree": {valued: "-L -P -I -o", output: "-o"},
	"rg":   {asks: []danger{{"", "--pre --hostname-bin", "runs another program"}}},
	"go": {
		valued: "-o -C -run -tags -ldflags", output: "-o",
		asks: []danger{{"get", "", installs}, {"install", "", installs}, {"clean", "-modcache", deletes}},
	},
	"gcc": {valued: "-o", output: "-o"}, "clang": {valued: "-o", output: "-o"}, "cc": {valued: "-o", output: "-o"},
	"cargo": {asks: []danger{
		{"install", "", installs}, {"uninstall", "", installs}, {"add", "", installs}, {"remove", "", installs},
		{"publish", "", shares}, {"yank", "", shares}, {"owner", "", shares},
	}},
	"gem":      {ask: installs, runs: []string{"list", "search", "info", "env", "which", "contents", "build"}},
	"bundle":   {asks: []danger{{"install", "", installs}, {"update", "", installs}, {"add", "", installs}, {"clean", "", installs}}},
	"composer": {asks: []danger{{"install", "", installs}, {"update", "", installs}, {"require", "", installs}, {"remove", "", installs}}},
	"pip":      {ask: installs, runs: []string{"list", "show", "freeze", "check", "config list", "index", "debug", "inspect"}},
	"brew":     {ask: installs, runs: []string{"list", "ls", "info", "search", "deps", "uses", "outdated", "config", "doctor", "leaves", "desc", "cat", "--prefix", "--cellar", "--repository", "--cache", "services list", "services info"}},
	"apt":      {ask: installs, runs: []string{"list", "show", "search", "policy"}},
	"dpkg":     {asks: []danger{{"", "-i -r -P --install --remove --purge --configure", installs}}},
	"dnf":      {ask: installs, runs: []string{"list", "info", "search", "repolist"}}, "yum": {ask: installs, runs: []string{"list", "info", "search"}},
	"apk": {ask: installs, runs: []string{"info", "list", "search"}}, "snap": {ask: installs, runs: []string{"list", "info", "find"}},
	"rpm": {asks: []danger{{"", "-i -e -U -F --install --erase --upgrade", installs}}}, "pacman": {asks: []danger{{"", "-S -R -U --sync --remove --upgrade", installs}}},
	"winget": {ask: installs, runs: []string{"list", "show", "search"}}, "choco": {ask: installs, runs: []string{"list", "info", "search"}}, "scoop": {ask: installs, runs: []string{"list", "info", "search"}},
	"port": {ask: installs, runs: []string{"list", "info", "search", "installed"}}, "mas": {ask: installs, runs: []string{"list", "search"}},
	"conda":  {ask: installs, runs: []string{"list", "info", "env list", "search"}},
	"pod":    {ask: installs, runs: []string{"list", "search", "env", "outdated"}},
	"nvm":    {ask: installs, runs: []string{"list", "ls", "current", "use", "which", "version"}},
	"dotnet": {asks: []danger{{"add", "", installs}, {"remove", "", installs}, {"tool install", "", installs}, {"nuget push", "", shares}}},
	"cmake":  {asks: []danger{{"", "--install", installs}}, valued: "-S -B -G -D --build --target -j"},
	"rustup": {ask: installs, runs: []string{"show", "toolchain list", "target list", "component list", "which"}},
	"twine":  {ask: shares, runs: []string{"check"}},

	"docker": {
		ask: "changes containers", valued: "-H --host --context -c --config -l --log-level -f --file -p --project-name --profile --env-file --project-directory",
		runs: []string{
			"ps", "images", "logs", "inspect", "version", "info", "stats", "top", "diff", "history", "port", "search", "events",
			"container ls", "container list", "container ps", "container logs", "container inspect", "container top", "container stats",
			"image ls", "image list", "image inspect", "image history", "volume ls", "volume list", "volume inspect",
			"network ls", "network list", "network inspect", "context ls", "context show", "context inspect", "system df", "system info",
			"build", "buildx build", "image build", "compose build", "compose ps", "compose logs", "compose ls", "compose version", "compose top", "compose images",
			"buildx ls", "buildx version", "manifest inspect", "node ls", "service ls", "service ps", "service logs", "stack ls", "stack ps",
		},
	},
	"compose": {
		ask: "changes containers", valued: "-f --file -p --project-name --profile --env-file --project-directory",
		runs: []string{"build", "ps", "logs", "ls", "version", "top", "images"},
	},
	"kubectl": {
		ask: infra, valued: "-n --namespace --context --cluster --kubeconfig -s --server --user -o --output -l --selector -f --filename -c --container",
		runs: []string{"get", "describe", "logs", "top", "explain", "version", "api-resources", "api-versions", "cluster-info", "diff", "auth can-i", "auth whoami", "config get-contexts", "config view", "config current-context", "config get-clusters", "events", "rollout status", "rollout history", "wait"},
	},
	"helm": {
		ask: infra, valued: "-n --namespace --kube-context --kubeconfig",
		runs: []string{"list", "ls", "status", "get", "history", "template", "lint", "show", "search", "version", "env", "repo list"},
	},
	"terraform":      {ask: infra, runs: []string{"version", "validate", "fmt", "show", "plan", "graph", "providers", "state list", "state show", "output", "-version", "workspace list", "workspace show"}},
	"terragrunt":     {ask: infra, runs: []string{"plan", "validate", "show", "hclfmt"}},
	"pulumi":         {ask: infra, runs: []string{"preview", "stack ls", "version", "whoami", "about", "logs"}, valued: "-s --stack -C --cwd"},
	"cdk":            {ask: infra, runs: []string{"list", "ls", "synth", "diff", "doctor"}},
	"ansible-vault":  {ask: "reads or changes stored secrets"},
	"ansible-galaxy": {ask: installs, runs: []string{"list", "collection list", "role list"}},
	"flyctl":         {ask: infra, runs: []string{"status", "logs", "apps list", "version"}}, "fly": {ask: infra, runs: []string{"status", "logs", "apps list", "version"}},
	"vercel": {ask: infra, runs: []string{"ls", "list", "logs", "inspect", "whoami"}}, "netlify": {ask: infra, runs: []string{"status", "sites:list", "dev", "build"}},
	"wrangler": {ask: infra, runs: []string{"dev", "whoami", "types"}}, "heroku": {ask: infra, runs: []string{"logs", "ps", "apps", "info"}},
	"railway": {ask: infra, runs: []string{"status", "logs", "whoami"}}, "firebase": {ask: infra, runs: []string{"projects:list", "emulators:start", "serve"}},
	"virsh": {ask: infra, runs: []string{"list", "dominfo", "domstate", "dumpxml"}},
	"qm":    {ask: infra, runs: []string{"list", "status", "config"}}, "pct": {ask: infra, runs: []string{"list", "status", "config"}},
	"pvesm":     {ask: disks, runs: []string{"status", "list"}},
	"tailscale": {ask: services, runs: []string{"status", "ip", "ping", "version", "netcheck", "whois"}},
	"wg":        {ask: services, runs: []string{"show", "pubkey"}}, "wg-quick": {ask: services},

	"zfs":      {ask: disks, runs: []string{"list", "get", "diff", "version"}, valued: "-o -t -s -S"},
	"zpool":    {ask: disks, runs: []string{"list", "status", "get", "iostat", "history", "version"}, valued: "-o"},
	"btrfs":    {ask: disks, runs: []string{"filesystem show", "filesystem df", "filesystem usage", "subvolume list", "device stats"}},
	"diskutil": {ask: disks, runs: []string{"list", "info", "activity", "apfs list"}},
	"hdiutil":  {ask: disks, runs: []string{"info", "imageinfo", "verify"}},
	"tmutil":   {ask: disks, runs: []string{"status", "listbackups", "listlocalsnapshots", "destinationinfo", "latestbackup"}},
	"systemctl": {
		ask: services, valued: "-n --lines -t --type -p --property --state",
		runs: []string{"status", "is-active", "is-enabled", "is-failed", "show", "cat", "list-units", "list-unit-files", "list-timers", "list-dependencies", "list-sockets", "--failed", "--all"},
	},
	"journalctl": {asks: []danger{{"", "--vacuum-size --vacuum-time --vacuum-files --rotate --flush", deletes}}, valued: "-u -n"},
	"launchctl":  {ask: services, runs: []string{"list", "print", "blame", "version"}},
	"rc-service": {ask: services}, "sv": {ask: services, runs: []string{"status"}},
	"defaults": {ask: services, runs: []string{"read", "read-type", "domains", "find"}},
	"sysctl":   {asks: []danger{{"", "-w -p --write --load", services}}},
	"scutil":   {asks: []danger{{"", "--set --reboot", services}}},
	"ufw":      {ask: services, runs: []string{"status"}}, "nft": {ask: services, runs: []string{"list"}},
	"pfctl": {asks: []danger{{"", "-f -F -d -e -k", services}}},
	"nginx": {asks: []danger{{"", "-s", services}}},
	"spctl": {asks: []danger{{"", "--master-disable --global-disable --add --remove", services}}},
	"xattr": {asks: []danger{{"", "-c -d -w", "changes the marks on a file, such as the one on downloads"}}},

	"pg_restore":    {asks: []danger{{"", "-c -d --clean --dbname", database}}, valued: "-d -h -p -U"},
	"mysqladmin":    {ask: database, runs: []string{"status", "ping", "version", "processlist", "variables"}, valued: "-u -h -P"},
	"rails":         {asks: []danger{{"db:drop", "", database}, {"db:reset", "", database}, {"db:migrate", "", database}, {"db:setup", "", database}, {"destroy", "", deletes}}},
	"restic":        {ask: database, runs: []string{"snapshots", "ls", "check", "stats", "diff", "find", "version"}, valued: "-r --repo -p --password-file"},
	"borg":          {ask: database, runs: []string{"list", "info", "check", "diff"}},
	"pm2":           {ask: services, runs: []string{"list", "ls", "status", "logs", "show", "describe"}},
	"supervisorctl": {ask: services, runs: []string{"status", "tail", "avail"}},
	"fuser":         {asks: []danger{{"", "-k -K --kill", stops}}},
	"security":      {ask: "reads or changes stored secrets", runs: []string{"find-identity", "list-keychains", "verify-cert", "cms"}},
	"vagrant":       {ask: infra, runs: []string{"status", "global-status", "ssh-config", "validate", "version"}},
	"kind":          {ask: infra, runs: []string{"get", "version"}},
	"minikube":      {ask: infra, runs: []string{"status", "ip", "logs", "version", "profile list"}},
	"eksctl":        {ask: infra, runs: []string{"get", "version", "info"}},
	"argocd":        {ask: infra, runs: []string{"app list", "app get", "app diff", "app logs", "version"}},
	"supabase":      {ask: infra, runs: []string{"status", "db diff", "db lint", "gen", "projects list"}},
	"serverless":    {ask: infra, runs: []string{"info", "print", "package", "logs"}},
	"sls":           {ask: infra, runs: []string{"info", "print", "package", "logs"}},
	"sam":           {ask: infra, runs: []string{"build", "validate", "local", "logs"}},
	"goreleaser":    {ask: shares, runs: []string{"check", "build", "healthcheck"}},
	"gzip":          {writes: true}, "gunzip": {writes: true}, "bzip2": {writes: true}, "xz": {writes: true}, "zstd": {writes: true, valued: "-o", output: "-o"},
	"redis-cli": {
		ask: database, valued: "-h -p -n -a -u",
		runs: []string{"ping", "PING", "info", "INFO", "get", "GET", "keys", "KEYS", "scan", "SCAN", "ttl", "TTL", "type", "TYPE", "exists", "EXISTS", "hgetall", "HGETALL", "hget", "HGET", "lrange", "LRANGE", "smembers", "SMEMBERS", "dbsize", "DBSIZE", "llen", "LLEN", "zrange", "ZRANGE"},
	},
	"history": {asks: []danger{{"", "-c -d -w", deletes}}},
	"xcrun": {asks: []danger{
		{"simctl erase", "", deletes}, {"simctl delete", "", deletes}, {"notarytool submit", "", shares}, {"altool", "", shares},
	}},
	"swift":   {asks: []danger{{"package reset", "", deletes}, {"package purge-cache", "", deletes}}},
	"alembic": {ask: database, runs: []string{"history", "current", "heads", "check", "show", "revision"}},
	"prisma":  {asks: []danger{{"db push", "", database}, {"migrate reset", "", database}, {"migrate deploy", "", database}}},
	"gpg":     {asks: []danger{{"", "--delete-keys --delete-secret-keys --export-secret-keys --delete-secret-and-public-key", "reads or changes stored secrets"}}},
}

func init() {
	for names, why := range always {
		for name := range set(names) {
			rules[name] = rule{ask: why}
		}
	}
}

var gitRules = []danger{
	{"push", "", shares}, {"pull", "", "changes your files with downloaded work"}, {"clone", "", "downloads a repository"},
	{"submodule add", "", "downloads a repository"}, {"submodule update", "", "downloads a repository"}, {"submodule deinit", "", loses},
	{"send-email", "", "sends mail"}, {"lfs push", "", shares}, {"subtree push", "", shares}, {"subtree pull", "", loses}, {"svn dcommit", "", shares},
	{"reset", "--hard --merge --keep", loses}, {"rebase", "", loses}, {"rm", "", deletes},
	{"filter-branch", "", loses}, {"filter-repo", "", loses}, {"update-ref", "", loses}, {"symbolic-ref", "", loses}, {"prune", "", loses},
	{"replace", "", loses}, {"fast-import", "", loses}, {"read-tree", "", loses}, {"checkout-index", "-f", loses},
	{"gc", "--prune --aggressive", loses}, {"reflog expire", "", loses}, {"reflog delete", "", loses},
	{"stash drop", "", loses}, {"stash clear", "", loses},
	{"branch", "-d -D -f -M -C --delete --force", loses}, {"tag", "-d -f --delete --force", loses},
	{"switch", "-f -C --force --force-create --discard-changes", loses}, {"checkout", "-f -B -p --force --ours --theirs --patch", loses},
	{"worktree remove", "", loses}, {"worktree prune", "", loses}, {"notes remove", "", loses}, {"notes prune", "", loses},
	{"remote add", "", setup}, {"remote remove", "", setup}, {"remote rm", "", setup}, {"remote rename", "", setup}, {"remote set-url", "", setup}, {"remote prune", "", setup},
	{"lfs prune", "", loses}, {"credential", "", reveals},
}
