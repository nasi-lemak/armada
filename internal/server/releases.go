package server

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"

	"github.com/nasi-lemak/armada/internal/api"
	"github.com/nasi-lemak/armada/internal/disk"
	"github.com/nasi-lemak/armada/internal/store"
)

var (
	packageRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	versionRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$`)
	platRe    = regexp.MustCompile(`^[a-z0-9_]{0,32}$`)
)

func (s *Server) handleListReleases(w http.ResponseWriter, r *http.Request) {
	rels, err := s.store.ListReleases(r.Context(), r.URL.Query().Get("package"))
	if err != nil {
		s.internalError(w, err)
		return
	}
	if rels == nil {
		rels = []*api.Release{}
	}
	s.signedBy(r.Context(), rels...)
	writeJSON(w, http.StatusOK, rels)
}

func (s *Server) handleGetRelease(w http.ResponseWriter, r *http.Request) {
	rel, err := s.store.GetRelease(r.Context(), r.PathValue("id"))
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "release not found")
		return
	} else if err != nil {
		s.internalError(w, err)
		return
	}
	// Sign it now if the server's key may (armadactl installer reads it).
	if err := s.ensureManifest(r.Context(), rel); err != nil {
		s.log.Warn("signing a release manifest", "release", rel.ID, "err", err)
	}
	s.signedBy(r.Context(), rel)
	writeJSON(w, http.StatusOK, rel)
}

func (s *Server) handleAdminArtifact(w http.ResponseWriter, r *http.Request) {
	s.serveArtifact(w, r, r.PathValue("id"))
}

type uploadResult struct {
	Release    *api.Release    `json:"release"`
	Deployment *api.Deployment `json:"deployment,omitempty"`
}

// handleUploadRelease accepts multipart/form-data with metadata fields
// (package, version, channel, os, arch, notes, auto_deploy) followed by a
// "file" part. The file is streamed to disk, hashed and signed.
func (s *Server) handleUploadRelease(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if mt, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); mt != "multipart/form-data" {
		writeError(w, http.StatusUnsupportedMediaType, "expected multipart/form-data")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, s.cfg.MaxArtifactBytes+1<<20)
	mr, err := r.MultipartReader()
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	now := s.now()
	rel := &api.Release{ID: newID("rel"), Channel: "stable", CreatedAt: now}
	autoDeploy := false
	var manifest []byte // signed elsewhere (armadactl releases upload --signing-key)
	var tmpPath string
	defer func() {
		if tmpPath != "" {
			os.Remove(tmpPath)
		}
	}()
	for {
		part, err := mr.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		if part.FormName() == "file" {
			if tmpPath != "" {
				writeError(w, http.StatusBadRequest, "only one file may be uploaded")
				return
			}
			f, err := os.CreateTemp(s.artifactDir, "upload-*")
			if err != nil {
				s.internalError(w, err)
				return
			}
			tmpPath = f.Name()
			h := sha256.New()
			n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(part, s.cfg.MaxArtifactBytes+1))
			if cerr := f.Close(); err == nil {
				err = cerr
			}
			if store.StorageProblem(err) != "" {
				os.Remove(tmpPath)
				tmpPath = ""
				s.noRoom(w, err)
				return
			}
			if err != nil {
				writeError(w, http.StatusBadRequest, "upload failed: "+err.Error())
				return
			}
			if n > s.cfg.MaxArtifactBytes {
				writeError(w, http.StatusRequestEntityTooLarge, "artifact too large")
				return
			}
			rel.Size = n
			rel.SHA256 = hex.EncodeToString(h.Sum(nil))
			continue
		}
		val, err := io.ReadAll(io.LimitReader(part, 64*1024))
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		v := strings.TrimSpace(string(val))
		switch part.FormName() {
		case "package":
			rel.Package = v
		case "version":
			rel.Version = v
		case "channel":
			if v != "" {
				rel.Channel = v
			}
		case "os":
			rel.OS = strings.ToLower(v)
		case "arch":
			rel.Arch = strings.ToLower(v)
		case "notes":
			rel.Notes = truncate(v, 8192)
		case "auto_deploy":
			autoDeploy, _ = strconv.ParseBool(v)
		case "security_version":
			if v != "" {
				n, err := strconv.ParseInt(v, 10, 64)
				if err != nil || n < 0 {
					writeError(w, http.StatusBadRequest, "security_version must be a whole number, 0 or more")
					return
				}
				rel.SecurityVersion = n
			}
		case "manifest":
			if v != "" {
				manifest = []byte(v)
			}
		case "version_code":
			if v != "" {
				n, err := strconv.ParseInt(v, 10, 64)
				if err != nil || n <= 0 {
					writeError(w, http.StatusBadRequest, "version_code must be a positive integer")
					return
				}
				rel.VersionCode = n
			}
		}
	}
	switch {
	case tmpPath == "":
		writeError(w, http.StatusBadRequest, "missing file part")
		return
	case !packageRe.MatchString(rel.Package):
		writeError(w, http.StatusBadRequest, "invalid or missing package name (letters, digits, . _ -)")
		return
	case !versionRe.MatchString(rel.Version):
		writeError(w, http.StatusBadRequest, "invalid or missing version")
		return
	case !channelRe.MatchString(rel.Channel):
		writeError(w, http.StatusBadRequest, "invalid channel")
		return
	case !platRe.MatchString(rel.OS) || !platRe.MatchString(rel.Arch):
		writeError(w, http.StatusBadRequest, "invalid os or arch")
		return
	}
	rel.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(s.signKey, api.SigningPayload(rel.Package, rel.Version, rel.SHA256)))
	if manifest != nil {
		t, err := s.loadTrust(ctx)
		if err != nil {
			s.internalError(w, err)
			return
		}
		if err := checkManifest(t, manifest, rel); err != nil {
			writeError(w, http.StatusBadRequest, "manifest: "+err.Error())
			return
		}
		rel.Manifest = manifest
	}
	// On disk before the release exists: devices are told its hash.
	if err := syncFile(tmpPath); err != nil {
		s.internalError(w, err)
		return
	}
	if err := disk.Rename(tmpPath, s.artifactPath(rel.ID)); err != nil {
		s.internalError(w, err)
		return
	}
	tmpPath = ""
	if err := syncDir(s.artifactDir); err != nil {
		os.Remove(s.artifactPath(rel.ID))
		s.internalError(w, err)
		return
	}
	if err := s.store.CreateRelease(ctx, rel); err != nil {
		os.Remove(s.artifactPath(rel.ID))
		if errors.Is(err, store.ErrConflict) {
			writeError(w, http.StatusConflict, "a release with this package, version and platform already exists")
			return
		}
		s.internalError(w, err)
		return
	}
	// With the server's key delegated, sign the manifest here.
	if err := s.ensureManifest(ctx, rel); err != nil {
		s.log.Warn("sign release manifest", "release", rel.ID, "err", err)
	}
	s.signedBy(ctx, rel)
	signed := ""
	if rel.SignedBy != "" {
		signed = ", manifest signed by " + rel.SignedBy
	}
	s.event(ctx, "release.created", "", "", fmt.Sprintf("release %s %s uploaded to %s (%s%s)", rel.Package, rel.Version, rel.Channel, humanBytes(rel.Size), signed))
	if rel.Size >= 1<<20 { // precompute the delta-update index off the request path
		s.bg.Add(1)
		go func(rel api.Release) {
			defer s.bg.Done()
			if _, err := s.chunkIndex(&rel); err != nil {
				s.log.Warn("chunk index", "release", rel.ID, "err", err)
			}
		}(*rel)
	}
	res := uploadResult{Release: rel}
	if autoDeploy {
		d, err := s.createDeployment(ctx, api.CreateDeploymentRequest{
			Name:      fmt.Sprintf("auto: %s %s → %s", rel.Package, rel.Version, rel.Channel),
			ReleaseID: rel.ID,
			Selector:  api.Selector{Channel: rel.Channel},
		})
		if err != nil {
			s.internalError(w, err)
			return
		}
		res.Deployment = d
	}
	writeJSON(w, http.StatusCreated, res)
}

func (s *Server) handleDeleteRelease(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	err := s.store.DeleteRelease(r.Context(), id)
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeError(w, http.StatusNotFound, "release not found")
		return
	case errors.Is(err, store.ErrInUse):
		writeError(w, http.StatusConflict, err.Error())
		return
	case err != nil:
		s.internalError(w, err)
		return
	}
	os.Remove(s.artifactPath(id))
	os.Remove(s.chunkPath(id))
	w.WriteHeader(http.StatusNoContent)
}

// noRoom answers an upload the disk had no room for. The partial file is
// gone again, so unlike a failing database this says nothing about the
// rest of the server.
func (s *Server) noRoom(w http.ResponseWriter, err error) {
	s.log.Error("upload failed", "err", err)
	msg := "the server has no room for this file: " + store.StorageProblem(err)
	if free, _, derr := disk.Space(s.cfg.DataDir); derr == nil {
		msg += fmt.Sprintf(" (%s free without it)", humanBytes(int64(free)))
	}
	writeError(w, http.StatusInsufficientStorage, msg)
}
