// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

// Package docker is a small read-only client for the Docker Engine API over
// the unix socket. It only implements what vetctl needs, without the Docker SDK.
package docker

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// ErrUnavailable means Docker is not installed or its socket is not reachable.
var ErrUnavailable = errors.New("docker is not available")

// Client talks to the Docker Engine API.
type Client struct {
	http   *http.Client
	socket string
}

// New returns a client for the socket, or ErrUnavailable if it does not exist.
func New(socket string) (*Client, error) {
	if socket == "" {
		socket = "/var/run/docker.sock"
	}
	if _, err := os.Stat(socket); err != nil {
		return nil, fmt.Errorf("%w: %s: %v", ErrUnavailable, socket, err)
	}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", socket)
		},
	}
	return &Client{socket: socket, http: &http.Client{Transport: tr, Timeout: 2 * time.Minute}}, nil
}

// Socket returns the socket path.
func (c *Client) Socket() string { return c.socket }

func (c *Client) do(ctx context.Context, method, path string, q url.Values, body any) (*http.Response, error) {
	u := "http://docker" + path
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, rd)
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	if resp.StatusCode >= 300 {
		defer resp.Body.Close()
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		var e struct{ Message string }
		if json.Unmarshal(msg, &e) == nil && e.Message != "" {
			return nil, fmt.Errorf("docker %s %s: %s", method, path, e.Message)
		}
		return nil, fmt.Errorf("docker %s %s: HTTP %d", method, path, resp.StatusCode)
	}
	return resp, nil
}

func (c *Client) getJSON(ctx context.Context, path string, q url.Values, v any) error {
	resp, err := c.do(ctx, http.MethodGet, path, q, nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	return json.NewDecoder(resp.Body).Decode(v)
}

// Port is a published or exposed container port.
type Port struct {
	IP          string `json:"IP"`
	PrivatePort int    `json:"PrivatePort"`
	PublicPort  int    `json:"PublicPort"`
	Type        string `json:"Type"`
}

// Container is an entry of GET /containers/json.
type Container struct {
	ID      string            `json:"Id"`
	Names   []string          `json:"Names"`
	Image   string            `json:"Image"`
	ImageID string            `json:"ImageID"`
	Command string            `json:"Command"`
	State   string            `json:"State"`
	Status  string            `json:"Status"`
	Ports   []Port            `json:"Ports"`
	Labels  map[string]string `json:"Labels"`
}

// Name returns the container name without the leading slash.
func (c Container) Name() string {
	if len(c.Names) == 0 {
		return c.ID[:min(12, len(c.ID))]
	}
	return strings.TrimPrefix(c.Names[0], "/")
}

// Containers lists containers (running only unless all is true).
func (c *Client) Containers(ctx context.Context, all bool) ([]Container, error) {
	q := url.Values{}
	if all {
		q.Set("all", "1")
	}
	var out []Container
	return out, c.getJSON(ctx, "/containers/json", q, &out)
}

// Mount is a container mount.
type Mount struct {
	Type        string `json:"Type"`
	Source      string `json:"Source"`
	Destination string `json:"Destination"`
	RW          bool   `json:"RW"`
}

// PortBinding is a host binding of a container port.
type PortBinding struct {
	HostIP   string `json:"HostIp"`
	HostPort string `json:"HostPort"`
}

// ContainerJSON is GET /containers/{id}/json (only the fields vetctl uses).
type ContainerJSON struct {
	ID      string `json:"Id"`
	Name    string `json:"Name"`
	Image   string `json:"Image"`
	Created string `json:"Created"`
	State   struct {
		Status     string `json:"Status"`
		Running    bool   `json:"Running"`
		Pid        int    `json:"Pid"`
		StartedAt  string `json:"StartedAt"`
		Restarting bool   `json:"Restarting"`
	} `json:"State"`
	Config struct {
		User         string              `json:"User"`
		Image        string              `json:"Image"`
		Env          []string            `json:"Env"`
		Labels       map[string]string   `json:"Labels"`
		ExposedPorts map[string]struct{} `json:"ExposedPorts"`
		Healthcheck  *struct {
			Test []string `json:"Test"`
		} `json:"Healthcheck"`
	} `json:"Config"`
	HostConfig struct {
		Privileged     bool                     `json:"Privileged"`
		NetworkMode    string                   `json:"NetworkMode"`
		PidMode        string                   `json:"PidMode"`
		IpcMode        string                   `json:"IpcMode"`
		CapAdd         []string                 `json:"CapAdd"`
		SecurityOpt    []string                 `json:"SecurityOpt"`
		ReadonlyRootfs bool                     `json:"ReadonlyRootfs"`
		PortBindings   map[string][]PortBinding `json:"PortBindings"`
		Devices        []struct {
			PathOnHost string `json:"PathOnHost"`
		} `json:"Devices"`
		RestartPolicy struct {
			Name string `json:"Name"`
		} `json:"RestartPolicy"`
		Memory   int64 `json:"Memory"`
		NanoCPUs int64 `json:"NanoCpus"`
	} `json:"HostConfig"`
	Mounts          []Mount `json:"Mounts"`
	NetworkSettings struct {
		Ports map[string][]PortBinding `json:"Ports"`
	} `json:"NetworkSettings"`
}

// ContainerName returns the name without the leading slash.
func (c ContainerJSON) ContainerName() string { return strings.TrimPrefix(c.Name, "/") }

// Inspect returns details of one container.
func (c *Client) Inspect(ctx context.Context, id string) (*ContainerJSON, error) {
	var out ContainerJSON
	if err := c.getJSON(ctx, "/containers/"+url.PathEscape(id)+"/json", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Image is an entry of GET /images/json.
type Image struct {
	ID          string   `json:"Id"`
	RepoTags    []string `json:"RepoTags"`
	RepoDigests []string `json:"RepoDigests"`
	Created     int64    `json:"Created"`
	Size        int64    `json:"Size"`
}

// Images lists local images.
func (c *Client) Images(ctx context.Context) ([]Image, error) {
	var out []Image
	return out, c.getJSON(ctx, "/images/json", nil, &out)
}

// ImageJSON is GET /images/{id}/json (fields vetctl uses).
type ImageJSON struct {
	ID           string   `json:"Id"`
	RepoTags     []string `json:"RepoTags"`
	RepoDigests  []string `json:"RepoDigests"`
	Created      string   `json:"Created"`
	Os           string   `json:"Os"`
	Architecture string   `json:"Architecture"`
	Config       struct {
		User   string            `json:"User"`
		Env    []string          `json:"Env"`
		Labels map[string]string `json:"Labels"`
	} `json:"Config"`
	RootFS struct {
		Layers []string `json:"Layers"`
	} `json:"RootFS"`
}

// InspectImage returns details of one image.
func (c *Client) InspectImage(ctx context.Context, ref string) (*ImageJSON, error) {
	var out ImageJSON
	if err := c.getJSON(ctx, "/images/"+url.PathEscape(ref)+"/json", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Info is GET /info (fields vetctl uses).
type Info struct {
	ServerVersion      string   `json:"ServerVersion"`
	SecurityOptions    []string `json:"SecurityOptions"`
	LiveRestoreEnabled bool     `json:"LiveRestoreEnabled"`
	DockerRootDir      string   `json:"DockerRootDir"`
	Driver             string   `json:"Driver"`
	Swarm              struct {
		LocalNodeState string `json:"LocalNodeState"`
	} `json:"Swarm"`
}

// Info returns daemon information.
func (c *Client) Info(ctx context.Context) (*Info, error) {
	var out Info
	if err := c.getJSON(ctx, "/info", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Exec runs a command in a running container and returns stdout, stderr
// and the exit code. It never allocates a TTY or sends stdin.
func (c *Client) Exec(ctx context.Context, id string, cmd ...string) (stdout, stderr []byte, exit int, err error) {
	var created struct {
		ID string `json:"Id"`
	}
	resp, err := c.do(ctx, http.MethodPost, "/containers/"+url.PathEscape(id)+"/exec", nil, map[string]any{
		"AttachStdout": true, "AttachStderr": true, "Tty": false, "Cmd": cmd,
	})
	if err != nil {
		return nil, nil, -1, err
	}
	err = json.NewDecoder(resp.Body).Decode(&created)
	resp.Body.Close()
	if err != nil {
		return nil, nil, -1, err
	}
	resp, err = c.do(ctx, http.MethodPost, "/exec/"+created.ID+"/start", nil, map[string]any{"Detach": false, "Tty": false})
	if err != nil {
		return nil, nil, -1, err
	}
	var so, se bytes.Buffer
	err = Demux(io.LimitReader(resp.Body, 64<<20), &so, &se)
	resp.Body.Close()
	if err != nil {
		return so.Bytes(), se.Bytes(), -1, err
	}
	var ins struct{ ExitCode int }
	if err := c.getJSON(ctx, "/exec/"+created.ID+"/json", nil, &ins); err != nil {
		return so.Bytes(), se.Bytes(), -1, err
	}
	return so.Bytes(), se.Bytes(), ins.ExitCode, nil
}

// Demux splits Docker's multiplexed stream (8 byte headers) into stdout and stderr.
func Demux(r io.Reader, stdout, stderr io.Writer) error {
	var hdr [8]byte
	for {
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
		n := int64(binary.BigEndian.Uint32(hdr[4:]))
		w := stdout
		if hdr[0] == 2 {
			w = stderr
		}
		if _, err := io.CopyN(w, r, n); err != nil {
			return err
		}
	}
}

// ReadFile copies one file out of a container (running or stopped) via the
// archive endpoint. Files larger than max bytes are truncated.
func (c *Client) ReadFile(ctx context.Context, id, path string, max int64) ([]byte, error) {
	files, err := c.ReadFiles(ctx, id, path, max, func(string) bool { return true })
	if err != nil {
		return nil, err
	}
	for _, b := range files {
		return b, nil
	}
	return nil, fmt.Errorf("%s: not a regular file", path)
}

// ReadFiles copies regular files below path out of a container. keep
// selects files by their path inside the container; max limits each file.
func (c *Client) ReadFiles(ctx context.Context, id, path string, max int64, keep func(string) bool) (map[string][]byte, error) {
	resp, err := c.do(ctx, http.MethodGet, "/containers/"+url.PathEscape(id)+"/archive", url.Values{"path": {path}}, nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	base := path[:strings.LastIndex(strings.TrimSuffix(path, "/"), "/")+1]
	out := map[string][]byte{}
	tr := tar.NewReader(resp.Body)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return out, nil
		}
		if err != nil {
			return out, err
		}
		if h.Typeflag != tar.TypeReg {
			continue
		}
		p := base + strings.TrimPrefix(h.Name, "./")
		if !keep(p) {
			continue
		}
		b, err := io.ReadAll(io.LimitReader(tr, max))
		if err != nil {
			return out, err
		}
		out[p] = b
	}
}

// ExportImage streams `docker save` output for an image (a tar archive of
// layers). The caller must close the reader.
func (c *Client) ExportImage(ctx context.Context, ref string) (io.ReadCloser, error) {
	resp, err := c.do(ctx, http.MethodGet, "/images/"+url.PathEscape(ref)+"/get", nil, nil)
	if err != nil {
		return nil, err
	}
	return resp.Body, nil
}
