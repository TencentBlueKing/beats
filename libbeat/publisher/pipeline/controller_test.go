// Licensed to Elasticsearch B.V. under one or more contributor
// license agreements. See the NOTICE file distributed with
// this work for additional information regarding copyright
// ownership. Elasticsearch B.V. licenses this file to you under
// the Apache License, Version 2.0 (the "License"); you may not use this file
// except in compliance with the License. You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package pipeline

import (
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/elastic/beats/libbeat/beat"
	"github.com/elastic/beats/libbeat/common"
	"github.com/elastic/beats/libbeat/logp"
	"github.com/elastic/beats/libbeat/outputs"
	"github.com/elastic/beats/libbeat/publisher"
	"github.com/elastic/beats/libbeat/publisher/queue"
	"github.com/elastic/beats/libbeat/publisher/queue/memqueue"
)

type blockingErrOutput struct {
	closed     atomic.Bool
	closeCh    chan struct{}
	closeOnce  sync.Once
	firstEnter chan struct{}
	enterOnce  sync.Once
	publishCnt atomic.Int64
	postClose  atomic.Int64
}

func newBlockingErrOutput() *blockingErrOutput {
	return &blockingErrOutput{
		closeCh:    make(chan struct{}),
		firstEnter: make(chan struct{}),
	}
}

func (o *blockingErrOutput) Close() error {
	o.closed.Store(true)
	o.closeOnce.Do(func() {
		close(o.closeCh)
	})
	return nil
}

func (o *blockingErrOutput) Publish(batch publisher.Batch) error {
	if o.closed.Load() {
		o.postClose.Add(1)
		return errors.New("output closed")
	}
	o.publishCnt.Add(1)
	o.enterOnce.Do(func() {
		close(o.firstEnter)
	})
	<-o.closeCh
	// Reliable GSE semantics: on shutdown/disconnect, do NOT ACK and do NOT call Cancelled.
	return errors.New("output closed")
}

func (o *blockingErrOutput) String() string { return "blocking-err-output" }

func TestPipelineCloseWithBackloggedBatches(t *testing.T) {
	const rounds = 100
	for round := 0; round < rounds; round++ {
		out := newBlockingErrOutput()
		var acked atomic.Int64

		p, err := New(
			beat.Info{Beat: "test"},
			Monitors{Logger: logp.NewLogger("test-pipeline")},
			func(ev queue.Eventer) (queue.Queue, error) {
				return memqueue.NewBroker(logp.NewLogger("memqueue"), memqueue.Settings{
					Eventer:        ev,
					Events:         1024,
					FlushMinEvents: 0,
					FlushTimeout:   time.Millisecond,
				}), nil
			},
			outputs.Group{
				Clients:   []outputs.Client{out},
				BatchSize: 1,
				Retry:     -1,
			},
			Settings{WaitCloseMode: NoWaitOnClose},
		)
		if err != nil {
			t.Fatalf("round %d: pipeline.New failed: %v", round, err)
		}

		if err := p.SetACKHandler(beat.PipelineACKHandler{
			ACKEvents: func(data []interface{}) {
				acked.Add(int64(len(data)))
			},
		}); err != nil {
			t.Fatalf("round %d: SetACKHandler failed: %v", round, err)
		}

		client, err := p.ConnectWith(beat.ClientConfig{
			PublishMode: beat.GuaranteedSend,
		})
		if err != nil {
			t.Fatalf("round %d: ConnectWith failed: %v", round, err)
		}

		// First event blocks inside output.Publish; subsequent events accumulate
		// inside memqueue/consumer so multiple batches are backlogged on Close().
		for i := 0; i < 16; i++ {
			client.Publish(beat.Event{
				Fields:  common.MapStr{"seq": i},
				Private: i,
			})
		}

		select {
		case <-out.firstEnter:
		case <-time.After(2 * time.Second):
			t.Fatalf("round %d: output Publish was never entered", round)
		}

		// Yield briefly so memqueue dispatches or lines up next batches against consumer/workQueue.
		time.Sleep(100 * time.Microsecond)

		done := make(chan struct{})
		go func() {
			defer close(done)
			_ = client.Close()
			_ = p.Close()
		}()

		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatalf("round %d: pipeline.Close() timed out", round)
		}

		if got := acked.Load(); got != 0 {
			t.Fatalf("round %d: unexpected ACKs = %d, want 0", round, got)
		}
		if got := out.postClose.Load(); got != 0 {
			t.Fatalf("round %d: batch dispatched to closed output %d times", round, got)
		}
	}
}

type asyncCallbackOutput struct {
	mu       sync.Mutex
	pending  []publisher.Batch
	received chan struct{}
	closeErr atomic.Bool
}

func newAsyncCallbackOutput() *asyncCallbackOutput {
	return &asyncCallbackOutput{
		received: make(chan struct{}, 32),
	}
}

func (o *asyncCallbackOutput) Close() error {
	o.mu.Lock()
	batches := append([]publisher.Batch(nil), o.pending...)
	o.pending = nil
	o.mu.Unlock()

	// Exercise >= 4 Retry and >= 4 Cancelled callbacks arriving after outputController
	// has closed the retryer loop (channel buffer size is 3).
	for i, b := range batches {
		if i%2 == 0 {
			b.Retry()
		} else {
			b.Cancelled()
		}
	}
	return nil
}

func (o *asyncCallbackOutput) Publish(batch publisher.Batch) error {
	o.mu.Lock()
	o.pending = append(o.pending, batch)
	o.mu.Unlock()
	select {
	case o.received <- struct{}{}:
	default:
	}
	return nil
}

func (o *asyncCallbackOutput) String() string { return "async-callback-output" }

func TestPipelineCloseAsyncOutputLateRetryAndCancelled(t *testing.T) {
	out := newAsyncCallbackOutput()
	var acked atomic.Int64

	p, err := New(
		beat.Info{Beat: "test"},
		Monitors{Logger: logp.NewLogger("test-pipeline")},
		func(ev queue.Eventer) (queue.Queue, error) {
			return memqueue.NewBroker(logp.NewLogger("memqueue"), memqueue.Settings{
				Eventer:        ev,
				Events:         1024,
				FlushMinEvents: 0,
				FlushTimeout:   time.Millisecond,
			}), nil
		},
		outputs.Group{
			Clients:   []outputs.Client{out},
			BatchSize: 1,
			Retry:     3,
		},
		Settings{WaitCloseMode: NoWaitOnClose},
	)
	if err != nil {
		t.Fatalf("pipeline.New failed: %v", err)
	}

	if err := p.SetACKHandler(beat.PipelineACKHandler{
		ACKEvents: func(data []interface{}) {
			acked.Add(int64(len(data)))
		},
	}); err != nil {
		t.Fatalf("SetACKHandler failed: %v", err)
	}

	client, err := p.ConnectWith(beat.ClientConfig{
		PublishMode: beat.GuaranteedSend,
	})
	if err != nil {
		t.Fatalf("ConnectWith failed: %v", err)
	}

	const batchCount = 8
	for i := 0; i < batchCount; i++ {
		client.Publish(beat.Event{
			Fields:  common.MapStr{"seq": i},
			Private: i,
		})
	}

	for i := 0; i < batchCount; i++ {
		select {
		case <-out.received:
		case <-time.After(2 * time.Second):
			t.Fatalf("timed out waiting for batch %d", i)
		}
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = client.Close()
		_ = p.Close()
	}()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("pipeline.Close() deadlocked on late Retry/Cancelled callbacks")
	}

	if got := acked.Load(); got != 0 {
		t.Fatalf("unexpected ACKs = %d, want 0", got)
	}
}
