# Running the playground safely

## Local access

`up` opens listeners on IPv4 loopback (`127.0.0.1`) only. Each TLS, mail and
SSH scenario gets one TCP port. Each DNS scenario gets one port for both UDP
and TCP, and a DNS scenario with a mail host also gets a second TCP port for
SMTP, which the operating system picks. The default port is 20000 plus the
scenario number. `--base 0` lets the operating system pick all of them. Ctrl-C or SIGTERM stops
the servers. `run` opens the ports of one scenario at a time and closes them
after each attempt. `verify` uses in-memory connections. Listing,
explaining and scoring scenarios open no ports.

Any process with access to that loopback interface can connect and affect
the exercise, including other users on the computer or a container sharing
its network namespace. Keep the lab on a private machine. Avoid forwarding
the ports. Some servers deliberately allow obsolete settings, delay or drop
connections, or present unsuitable certificates. Use only test data.

## Files and programs

The lab generates test keys in memory. `up --ca file` writes the public
authority certificate. `run` places it in a temporary directory and removes
that directory on exit. Never install it in a system trust store.
Files chosen with `--ca` and `-o` are replaced on successful write.
Check reports before sharing them. They can contain paths, arguments,
versions and error messages. Keep credentials out of all of these.

Scenario handlers make no outgoing connections and run no commands. The DNS
scenarios answer from their own data and never forward a query.
`run` launches the chosen tool with your permissions, environment and
working directory. It provides no sandbox for that tool. Use trusted
executables, check the tool's own network settings and disable external
lookups and updates. On systems built with Go's `unix` tag, a timeout
asks the OS to stop the tool's process group. A child that changed groups
can outlive it. Other builds stop only the tool.

## Reporting a problem

Private contact: use **Report a vulnerability** in the Security tab of the repository.

Include the pqplay revision, operating system, Go version, scenario id
and the smallest local example that shows the problem. Remove personal
data and secrets. Keep sensitive details out of public issues.
