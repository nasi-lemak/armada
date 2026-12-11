package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/nasi-lemak/armada/internal/api"
)

func (c *cli) releases(verb string, args []string) error {
	switch verb {
	case "", "list", "ls":
		fs := flag.NewFlagSet("releases list", flag.ContinueOnError)
		pkg := fs.String("package", "", "")
		if _, err := parse(fs, args); err != nil {
			return err
		}
		var rels []api.Release
		if err := c.do("GET", "/api/v1/releases?package="+url.QueryEscape(*pkg), nil, &rels); err != nil {
			return err
		}
		if c.json {
			return c.printJSON(rels)
		}
		var rows [][]string
		for _, r := range rels {
			plat := dash(r.OS) + "/" + dash(r.Arch)
			if r.OS == "" && r.Arch == "" {
				plat = "any"
			}
			rows = append(rows, []string{r.ID, r.Package, r.Version, r.Channel, plat, bytesH(uint64(r.Size)), r.SHA256[:12], ago(r.CreatedAt)})
		}
		c.table("ID\tPACKAGE\tVERSION\tCHANNEL\tPLATFORM\tSIZE\tSHA256\tCREATED", rows)
		return nil
	case "upload", "create", "push":
		fs := flag.NewFlagSet("releases upload", flag.ContinueOnError)
		fields := map[string]*string{}
		for _, f := range []string{"package", "version", "channel", "os", "arch", "notes", "version-code", "security-version"} {
			fields[f] = fs.String(f, "", "")
		}
		autoDeploy := fs.Bool("auto-deploy", false, "")
		signingKey := fs.String("signing-key", "", "")
		manifestFile := fs.String("manifest", "", "")
		pos, err := parse(fs, args)
		if err != nil {
			return err
		}
		if err := need(pos, 1, "artifact file"); err != nil {
			return err
		}
		if *fields["package"] == "" || *fields["version"] == "" {
			return errors.New("--package and --version are required")
		}
		if err := addManifest(fields, *signingKey, *manifestFile, pos[0]); err != nil {
			return err
		}
		return c.upload(fields, *autoDeploy, pos[0])
	case "upload-agents":
		fs := flag.NewFlagSet("releases upload-agents", flag.ContinueOnError)
		channel := fs.String("channel", "", "")
		securityVersion := fs.String("security-version", "", "")
		signingKey := fs.String("signing-key", "", "")
		pos, err := parse(fs, args)
		if err != nil {
			return err
		}
		if err := need(pos, 1, "directory with armada-agent builds (from make agents or tools/release)"); err != nil {
			return err
		}
		builds, err := agentBuilds(pos[0])
		if err != nil {
			return err
		}
		for _, b := range builds {
			fields := map[string]*string{"package": ptr(api.AgentPackage), "version": &b.version, "channel": channel, "os": &b.os, "arch": &b.arch,
				"notes": ptr(""), "version-code": ptr(""), "security-version": securityVersion}
			if err := addManifest(fields, *signingKey, "", b.path); err != nil {
				return fmt.Errorf("%s: %w", b.path, err)
			}
			fmt.Fprintf(c.out, "%s %s/%s: ", b.version, b.os, b.arch)
			if err := c.upload(fields, false, b.path); err != nil {
				return fmt.Errorf("%s: %w", b.path, err)
			}
		}
		return nil
	case "delete", "rm":
		if err := need(args, 1, "release id"); err != nil {
			return err
		}
		if err := c.do("DELETE", "/api/v1/releases/"+url.PathEscape(args[0]), nil, nil); err != nil {
			return err
		}
		fmt.Fprintln(c.out, "deleted", args[0])
		return nil
	}
	return fmt.Errorf("unknown releases command %q", verb)
}

func (c *cli) upload(fields map[string]*string, autoDeploy bool, path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	pr, pw := io.Pipe()
	mw := multipart.NewWriter(pw)
	go func() {
		err := func() error {
			keys := []string{"package", "version", "channel", "os", "arch", "notes", "version-code", "security-version", "manifest"}
			for _, k := range keys {
				if v := fields[k]; v != nil && *v != "" {
					if err := mw.WriteField(strings.ReplaceAll(k, "-", "_"), *v); err != nil {
						return err
					}
				}
			}
			if err := mw.WriteField("auto_deploy", strconv.FormatBool(autoDeploy)); err != nil {
				return err
			}
			part, err := mw.CreateFormFile("file", filepath.Base(path))
			if err != nil {
				return err
			}
			if _, err := io.Copy(part, f); err != nil {
				return err
			}
			return mw.Close()
		}()
		pw.CloseWithError(err)
	}()
	req, err := http.NewRequest("POST", c.server+"/api/v1/releases", pr)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", mw.FormDataContentType())
	var res struct {
		Release    api.Release     `json:"release"`
		Deployment *api.Deployment `json:"deployment"`
	}
	if err := c.send(req, &res); err != nil {
		return err
	}
	if c.json {
		return c.printJSON(res)
	}
	signed := ""
	if res.Release.SignedBy != "" {
		signed = ", manifest signed by " + res.Release.SignedBy
	}
	fmt.Fprintf(c.out, "release %s: %s %s (%s, sha256 %s%s)\n", res.Release.ID, res.Release.Package, res.Release.Version, bytesH(uint64(res.Release.Size)), res.Release.SHA256, signed)
	if res.Deployment != nil {
		fmt.Fprintf(c.out, "auto-deploy started: %s (stages %v)\n", res.Deployment.ID, res.Deployment.Strategy.Stages)
	}
	return nil
}

// addManifest puts a signed manifest in the upload: signed here with a
// delegated key (--signing-key), or read from a file (--manifest, made by
// armadactl trust sign).
func addManifest(fields map[string]*string, signingKey, manifestFile, path string) error {
	switch {
	case signingKey != "" && manifestFile != "":
		return errors.New("use --signing-key or --manifest, not both")
	case signingKey != "":
		m, err := signManifest(signingKey, fields, path)
		if err != nil {
			return err
		}
		fields["manifest"] = &m
	case manifestFile != "":
		b, err := os.ReadFile(manifestFile)
		if err != nil {
			return err
		}
		m := strings.TrimSpace(string(b))
		fields["manifest"] = &m
	}
	return nil
}

type agentBuild struct{ path, version, os, arch string }

// agentBuildName matches armada-agent_<version>_<os>_<arch>[.exe], as
// make agents and tools/release name them.
var agentBuildName = regexp.MustCompile(`^armada-agent_(.+)_(linux|darwin|windows|freebsd|openbsd|netbsd)_([a-z0-9]+)(\.exe)?$`)

func agentBuilds(dir string) ([]agentBuild, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var out []agentBuild
	versions := map[string]bool{}
	for _, e := range entries {
		m := agentBuildName.FindStringSubmatch(e.Name())
		if m == nil || e.IsDir() {
			continue
		}
		out = append(out, agentBuild{path: filepath.Join(dir, e.Name()), version: m[1], os: m[2], arch: m[3]})
		versions[m[1]] = true
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no armada-agent_<version>_<os>_<arch> files in %s", dir)
	}
	if len(versions) > 1 {
		return nil, fmt.Errorf("%s holds builds of %d versions; give a directory with one", dir, len(versions))
	}
	return out, nil
}
