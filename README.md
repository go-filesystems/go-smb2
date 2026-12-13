smb2
====

[![Build Status](https://github.com/cloudsoda/go-smb2/actions/workflows/go.yml/badge.svg)](https://github.com/cloudsoda/go-smb2/actions/workflows/go.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/cloudsoda/go-smb2.svg)](https://pkg.go.dev/github.com/cloudsoda/go-smb2)

Description
-----------

An SMB2/3 client implementation. This is a fork of the project [github.com/hirochachacha/go-smb2](https://github.com/hirochachacha/go-smb2). Any releases will be pre-1.0.0 for some time as features and bug fixes are implemented.

This copy (`github.com/go-filesystems/go-smb2`) is a fork of
[cloudsoda/go-smb2](https://github.com/cloudsoda/go-smb2) with one addition:
`Negotiator.RequireEncryption`. With it the session is encrypted-only: every
request after session setup is sent encrypted (the server need not ask for it),
an unencrypted response is refused, and `Dial` fails with
`ErrEncryptionRequired` when the server cannot encrypt (dialect below 3.0, no
encryption capability, no cipher in 3.1.1, guest or anonymous session).
`Session.Encrypted()` and `Share.Encrypted()` report the state in use. The
module path is renamed so that `go install` works for programs that depend on
it (a `replace` directive would break it).

Security defaults
-----------------

Message signing is required by default. `Dial` fails when the server does not
support signing, when the session is guest or anonymous (neither can sign), or
when the final session-setup response is unsigned. Afterwards a response that is
unsigned or carries a wrong signature fails only that operation (encrypted
messages are authenticated by their encryption instead). Signatures are
compared in constant time, and a decrypted message whose size, header or
session id disagrees with its transform header is dropped. For SMB 3.1.1 the negotiate
response must carry the pre-authentication integrity context. To talk to a
legacy server that cannot sign, set `Negotiator.AllowUnsigned: true`; this is
INSECURE (an on-path attacker can alter traffic) and exists only as an
explicit opt-out. `RequireMessageSigning` is implied and may not be combined
with `AllowUnsigned`. Whenever the client offered 3.x but did not end on 3.1.1
(3.0, 3.0.2, or a downgrade to 2.x), the first tree connect is followed by a
signed `FSCTL_VALIDATE_NEGOTIATE_INFO` (dialect downgrade protection, MS-SMB2
3.2.5.5). Any failure (a mismatch, STATUS_ACCESS_DENIED, an unsigned or
forged answer, another error status, a malformed answer) makes `Mount` fail and
terminates the connection (3.2.5.14.12); a mismatch also logs the session off
(3.2.4.23). A server answering the SMB2 wildcard dialect (0x02FF) is refused,
so a forged reply cannot force a 2.1-only offer. A signed STATUS_NOT_SUPPORTED,
INVALID_DEVICE_REQUEST or FILE_CLOSED is tolerated only when the negotiated
dialect is below 3.0 (a 2.x server cannot implement the IOCTL); from a 3.0 or
3.0.2 server it is a downgrade and is refused (3.3.5.15.12). A legacy 2.x server
that answers with an unsigned error needs the spec's own opt-out,
`Negotiator.SkipSecureNegotiate` (RequireSecureNegotiate = FALSE, INSECURE).
Guest and anonymous sessions have no key and are not validated.
Set `GO_SMB2_DEBUG=1` to log skipped packets to stderr (no keys are logged).

Installation
------------

`go get github.com/go-filesystems/go-smb2`

Documentation
-------------

https://pkg.go.dev/github.com/cloudsoda/go-smb2

Examples
--------

### List share names ###

```go
package main

import (
	"fmt"
	"net"

	"github.com/go-filesystems/go-smb2"
)

func main() {
	d := &smb2.Dialer{
		Initiator: &smb2.NTLMInitiator{
			User:     "USERNAME",
			Password: "PASSWORD",
		},
	}

	s, err := d.Dial(context.Background(), "SERVERNAME:445")
	if err != nil {
		panic(err)
	}
	defer s.Logoff()

	names, err := s.ListSharenames()
	if err != nil {
		panic(err)
	}

	for _, name := range names {
		fmt.Println(name)
	}
}
```

### List shares with their type and description ###

`ListShares` returns the same shares as `ListSharenames`, along with the type
and the description that the server reports for each one.

```go
	shares, err := s.ListShares()
	if err != nil {
		panic(err)
	}

	for _, share := range shares {
		// Skip printers, IPC, and shares reserved for remote administration.
		if share.Type() != smb2.ShareTypeDiskTree || share.IsSpecial() {
			continue
		}
		fmt.Printf("%s\t%s\n", share.Name, share.Comment)
	}
```

### File manipulation ###

```go
package main

import (
	"io"
	"net"

	"github.com/go-filesystems/go-smb2"
)

func main() {
	d := &smb2.Dialer{
		Initiator: &smb2.NTLMInitiator{
			User:     "USERNAME",
			Password: "PASSWORD",
		},
	}

	s, err := d.Dial(context.Background(), "SERVERNAME:445")
	if err != nil {
		panic(err)
	}
	defer s.Logoff()

	fs, err := s.Mount("SHARENAME")
	if err != nil {
		panic(err)
	}
	defer fs.Umount()

	f, err := fs.Create("hello.txt")
	if err != nil {
		panic(err)
	}
	defer fs.Remove("hello.txt")
	defer f.Close()

	_, err = f.Write([]byte("Hello world!"))
	if err != nil {
		panic(err)
	}

	_, err = f.Seek(0, io.SeekStart)
	if err != nil {
		panic(err)
	}

	bs, err := io.ReadAll(f)
	if err != nil {
		panic(err)
	}

	fmt.Println(string(bs))
}
```

### Check error types ###

```go
package main

import (
	"context"
	"fmt"
	"net"
	"os"

	"github.com/go-filesystems/go-smb2"
)

func main() {
	d := &smb2.Dialer{
		Initiator: &smb2.NTLMInitiator{
			User:     "USERNAME",
			Password: "PASSWORD",
		},
	}

	s, err := d.Dial(context.Background(), "SERVERNAME:445")
	if err != nil {
		panic(err)
	}
	defer s.Logoff()

	fs, err := s.Mount("SHARENAME")
	if err != nil {
		panic(err)
	}
	defer fs.Umount()

	_, err = fs.Open("notExist.txt")

	fmt.Println(os.IsNotExist(err)) // true
	fmt.Println(os.IsExist(err))    // false

	fs.WriteFile("hello2.txt", []byte("test"), 0444)
	err = fs.WriteFile("hello2.txt", []byte("test2"), 0444)
	fmt.Println(os.IsPermission(err)) // true

	ctx, cancel := context.WithTimeout(context.Background(), 0)
	defer cancel()

	_, err = fs.WithContext(ctx).Open("hello.txt")

	fmt.Println(os.IsTimeout(err)) // true
}
```

### Glob and WalkDir through FS interface ###

```go
package main

import (
	"fmt"
	"net"
	iofs "io/fs"

	"github.com/go-filesystems/go-smb2"
)

func main() {
	d := &smb2.Dialer{
		Initiator: &smb2.NTLMInitiator{
			User:     "USERNAME",
			Password: "PASSWORD",
		},
	}

	s, err := d.Dial(context.Background(), "SERVERNAME:445")
	if err != nil {
		panic(err)
	}
	defer s.Logoff()

	fs, err := s.Mount("SHARENAME")
	if err != nil {
		panic(err)
	}
	defer fs.Umount()

	matches, err := iofs.Glob(fs.DirFS("."), "*")
	if err != nil {
		panic(err)
	}
	for _, match := range matches {
		fmt.Println(match)
	}

	err = iofs.WalkDir(fs.DirFS("."), ".", func(path string, d iofs.DirEntry, err error) error {
		fmt.Println(path, d, err)

		return nil
	})
	if err != nil {
		panic(err)
	}
}
```

### Authenticate with Kerberos

> [!NOTE]
> See [gokrb5 documentation](https://github.com/jcmturner/gokrb5/blob/master/v8/USAGE.md) for more details on how to initialize a Kerberos client.

```go
package main

import (
	"context"
	"fmt"

	"github.com/go-filesystems/go-smb2"
	"github.com/jcmturner/gokrb5/v8/client"
	"github.com/jcmturner/gokrb5/v8/config"
)

func main() {
	cfg, err := config.Load("/etc/krb5.conf")
	if err != nil {
		panic(err)
	}

	cl := client.NewWithPassword("USERNAME", "REALM", "PASSWORD", cfg)

	d := &smb2.Dialer{
		Initiator: &smb2.Krb5Initiator{
			Client:    cl,
			TargetSPN: "cifs/SERVERNAME",
		},
	}

	s, err := d.Dial(context.Background(), "SERVERNAME:445")
	if err != nil {
		panic(err)
	}
	defer s.Logoff()

	names, err := s.ListSharenames()
	if err != nil {
		panic(err)
	}

	for _, name := range names {
		fmt.Println(name)
	}
}
```
