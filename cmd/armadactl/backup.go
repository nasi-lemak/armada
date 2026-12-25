package main

import (
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

func (c *cli) backup(args []string) error {
	if len(args) > 0 && args[0] == "" {
		args = args[1:]
	}
	fs := flag.NewFlagSet("backup", flag.ContinueOnError)
	out := fs.String("o", "", "")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	req, err := http.NewRequest("GET", c.server+"/api/v1/backup", nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	resp, err := httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("backup failed: HTTP %d %s", resp.StatusCode, strings.TrimSpace(string(b)))
	}
	encrypted := resp.Header.Get("X-Armada-Backup-Encrypted") != ""
	if *out == "-" { // to stdout, e.g. to encrypt it on the way: armadactl backup -o - | age …
		_, err := io.Copy(os.Stdout, resp.Body)
		return err
	}
	if *out == "" {
		*out = "armada-backup-" + time.Now().Format("20060102-150405") + ".tar.gz"
		if encrypted { // the server encrypts for its -backup-encrypt-to recipients
			*out += ".age"
		}
	}
	f, err := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	n, err := io.Copy(f, resp.Body)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(*out)
		return fmt.Errorf("backup interrupted: %w", err)
	}
	if encrypted {
		fmt.Fprintf(c.out, "wrote %s (%s), encrypted for the server's backup recipients. Restore it with -backup-identity.\n", *out, bytesH(uint64(n)))
		return nil
	}
	fmt.Fprintf(c.out, "wrote %s (%s). It contains the signing keys: store it securely.\n", *out, bytesH(uint64(n)))
	return nil
}
