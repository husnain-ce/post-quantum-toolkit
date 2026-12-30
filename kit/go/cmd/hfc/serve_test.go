// SPDX-License-Identifier: Apache-2.0 OR MIT

//go:build darwin || linux

package main

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	hfc "github.com/husnain-ce/post-quantum-toolkit/kit/go"
)

// TestServeProgram runs the real program, because signals reach a process.
func TestServeProgram(t *testing.T) {
	dir := prepare(t, hfc.HybridX25519)
	program := filepath.Join(dir, "program")
	if out, err := exec.Command("go", "build", "-o", program, ".").CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	short, err := os.MkdirTemp("/tmp", "hfc-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(short)
	socket := filepath.Join(short, "s")
	for _, stop := range []os.Signal{syscall.SIGTERM, syscall.SIGINT} {
		var log bytes.Buffer
		c := exec.Command(program, "serve", "--socket", socket, "--policy", "policy", "--key", "me",
			"--trust", "signer.pub", "--to", "me.pub", "--sign", "signer")
		c.Dir = dir
		pipe, err := c.StderrPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := c.Start(); err != nil {
			t.Fatal(err)
		}
		lines := bufio.NewReader(io.TeeReader(pipe, &log))
		if _, err := lines.ReadString('\n'); err != nil {
			t.Fatal(err)
		}
		useService(t, socket)
		if err := c.Process.Signal(stop); err != nil {
			t.Fatal(err)
		}
		if _, err := io.Copy(io.Discard, lines); err != nil {
			t.Fatal(err)
		}
		if err := c.Wait(); err != nil {
			t.Errorf("after %v: %v", stop, err)
		}
		if want := "hfc: ready on " + socket + "\n"; log.String() != want {
			t.Errorf("the program wrote %q", log.String())
		}
		if _, err := os.Lstat(socket); !os.IsNotExist(err) {
			t.Errorf("after %v the socket is still there", stop)
		}
	}
}

func useService(t *testing.T, socket string) {
	t.Helper()
	client := &http.Client{Transport: &http.Transport{
		DialContext: func(context.Context, string, string) (net.Conn, error) { return net.Dial("unix", socket) },
	}}
	defer client.CloseIdleConnections()
	body := "a secret line"
	for _, path := range []string{"seal", "open"} {
		r, err := client.Post("http://local/v0/"+path+"?purpose=archive", "application/octet-stream", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		answer, err := io.ReadAll(r.Body)
		r.Body.Close()
		if err != nil || r.StatusCode != http.StatusOK {
			t.Fatalf("%s: %d %s, %v", path, r.StatusCode, answer, err)
		}
		body = string(answer)
	}
	if body != "a secret line" {
		t.Errorf("got %q", body)
	}
}
