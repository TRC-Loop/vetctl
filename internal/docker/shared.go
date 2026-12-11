// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package docker

import (
	"context"

	"github.com/TRC-Loop/vetctl/internal/scan"
)

// Shared returns the scan wide Docker client, or ErrUnavailable.
func Shared(env *scan.Env) (*Client, error) {
	v, err := env.Memo("docker.client", func() (any, error) {
		return New(env.FS.Path(env.Config.Docker.Socket))
	})
	if err != nil {
		return nil, err
	}
	return v.(*Client), nil
}

// Snapshot is the container and image state shared by modules in one scan.
type Snapshot struct {
	Containers []ContainerJSON
	Images     []Image
}

// SharedSnapshot inspects all running containers and lists images once per scan.
func SharedSnapshot(ctx context.Context, env *scan.Env) (*Snapshot, error) {
	v, err := env.Memo("docker.snapshot", func() (any, error) {
		c, err := Shared(env)
		if err != nil {
			return nil, err
		}
		list, err := c.Containers(ctx, false)
		if err != nil {
			return nil, err
		}
		snap := &Snapshot{}
		for _, ct := range list {
			ins, err := c.Inspect(ctx, ct.ID)
			if err != nil {
				continue
			}
			snap.Containers = append(snap.Containers, *ins)
		}
		snap.Images, err = c.Images(ctx)
		return snap, err
	})
	if err != nil {
		return nil, err
	}
	return v.(*Snapshot), nil
}
