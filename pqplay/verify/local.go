// SPDX-License-Identifier: Apache-2.0 OR MIT

package verify

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/husnain-ce/post-quantum-toolkit/pqplay/play"
)

// ObserveLocal checks a server factory in memory. A fresh start per offer
// and a shared run use one connection and time budget between them. Only
// the protocol and factory are needed, never the questions or answers.
func ObserveLocal(ctx context.Context, lab *play.Lab, protocol play.Protocol, factory func(*play.Lab) (play.Handler, error)) (Observations, error) {
	if lab == nil || factory == nil {
		return nil, errors.New("local verification needs a lab and a server factory")
	}
	var servers sync.WaitGroup
	defer servers.Wait()
	serve := func(ctx context.Context, h play.Handler) dialFunc {
		m := play.NewMemory()
		servers.Go(func() { play.ServeListener(ctx, m, h) })
		return m.Dial
	}
	if protocol == play.DNS {
		ctx, cancel := context.WithTimeout(ctx, maxDuration)
		defer cancel()
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		handler, err := factory(lab)
		if err != nil {
			return nil, err
		}
		h, ok := handler.(*play.DNSHandler)
		if !ok || h == nil || h.Reply == nil {
			return nil, errors.New("local DNS verification needs a DNS handler")
		}
		// Use one zone for both transports and the certificate it names.
		d := dnsClient{tcp: serve(ctx, h), udp: h.Reply, pool: lab.Pool()}
		if h.Mail != nil {
			d.mail = serve(ctx, h.Mail)
		}
		return d.observe(ctx)
	}
	var stop context.CancelFunc
	start := func(ctx context.Context) (dialFunc, error) {
		if stop != nil {
			stop()
		}
		h, err := factory(lab)
		if err != nil {
			return nil, err
		}
		ctx, stop = context.WithCancel(ctx)
		return serve(ctx, h), nil
	}
	return Options{Pause: time.Second}.observe(ctx, protocol, lab.Pool(), nil, start)
}

// Result is one scenario's comparison or the error that prevented it.
type Result struct {
	Differences []Difference
	Err         error
}

// CheckAll runs up to 40 independent servers side by side, then compares
// the observations, including twins. Results follow catalogue order.
func CheckAll(ctx context.Context, list []play.Scenario) ([]Result, error) {
	lab, err := play.NewLab()
	if err != nil {
		return nil, err
	}
	results := make([]Result, len(list))
	observed := make([]Observations, len(list))
	jobs := make(chan int, len(list))
	for i := range list {
		jobs <- i
	}
	close(jobs)
	var workers sync.WaitGroup
	for range min(40, len(list)) {
		workers.Go(func() {
			for i := range jobs {
				if ctx.Err() != nil {
					return
				}
				s := list[i]
				observed[i], results[i].Err = ObserveLocal(ctx, lab, s.Protocol, s.New)
			}
		})
	}
	workers.Wait()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	seen := make(map[string]Observations, len(list))
	for i, s := range list {
		if results[i].Err == nil {
			seen[s.ID] = observed[i]
		}
	}
	diffs := CompareAll(list, seen)
	for i, s := range list {
		if results[i].Err == nil {
			results[i].Differences = diffs[s.ID]
		}
	}
	return results, nil
}
