package events

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"

	"aether/internal/report"
)

const (
	defaultEphemeralBufferSize = 256
	defaultOutBufferSize       = 512
	defaultCriticalQueueSize   = 1024
)

// EventBus provides bounded asynchronous delivery. Critical events apply
// publisher backpressure when a subscriber reaches its queue limit; ephemeral
// events are dropped when subscribers lag.
type EventBus struct {
	mu             sync.RWMutex
	attachMu       sync.Mutex
	subscribers    map[int64]*Subscription
	attachedReps   map[report.Reporter]*Subscription
	nextID         atomic.Int64
	closed         atomic.Bool
	deliveryLosses atomic.Int64
	reporterWaits  []chan struct{}
	reporterErr    error
}

// NewEventBus instantiates a ready-to-use EventBus.
func NewEventBus() *EventBus {
	return &EventBus{
		subscribers:  make(map[int64]*Subscription),
		attachedReps: make(map[report.Reporter]*Subscription),
	}
}

// Subscription represents an active event stream for a subscriber.
type Subscription struct {
	id           int64
	bus          *EventBus
	outChan      chan Event
	critQueue    []Event
	critMu       sync.Mutex
	critSlots    chan struct{}
	notifyCh     chan struct{}
	ephemCh      chan Event
	done         chan struct{}
	dispatchDone chan struct{}
	sealed       bool
	dropped      atomic.Int64
	closed       atomic.Bool
	closeOnce    sync.Once
}

// Subscribe registers a new subscriber receiving events via a dedicated channel.
func (b *EventBus) Subscribe() *Subscription {
	b.mu.Lock()
	if b.closed.Load() {
		b.mu.Unlock()
		sub := &Subscription{
			outChan:      make(chan Event),
			done:         make(chan struct{}),
			dispatchDone: make(chan struct{}),
		}
		close(sub.outChan)
		close(sub.done)
		close(sub.dispatchDone)
		sub.closed.Store(true)
		return sub
	}

	id := b.nextID.Add(1)
	sub := &Subscription{
		id:           id,
		bus:          b,
		outChan:      make(chan Event, defaultOutBufferSize),
		critQueue:    make([]Event, 0, 64),
		critSlots:    make(chan struct{}, defaultCriticalQueueSize),
		notifyCh:     make(chan struct{}, 1),
		ephemCh:      make(chan Event, defaultEphemeralBufferSize),
		done:         make(chan struct{}),
		dispatchDone: make(chan struct{}),
	}

	b.subscribers[id] = sub
	b.mu.Unlock()

	go sub.dispatchLoop()

	return sub
}

// AttachReporter connects a report.Reporter as a subscriber to the event bus,
// forwarding all FindingRaised events into the reporter losslessly.
// Multiple calls with the same Reporter instance are idempotent and return the existing subscription.
func (b *EventBus) AttachReporter(rep report.Reporter) *Subscription {
	b.attachMu.Lock()
	defer b.attachMu.Unlock()
	if rep == nil || b.closed.Load() {
		return nil
	}

	b.mu.Lock()
	if b.attachedReps == nil {
		b.attachedReps = make(map[report.Reporter]*Subscription)
	}
	if existing, ok := b.attachedReps[rep]; ok {
		b.mu.Unlock()
		return existing
	}
	b.mu.Unlock()

	sub := b.Subscribe()

	b.mu.Lock()
	b.attachedReps[rep] = sub
	workerDone := make(chan struct{})
	b.reporterWaits = append(b.reporterWaits, workerDone)
	b.mu.Unlock()

	go func() {
		defer close(workerDone)
		defer sub.Close()
		for e := range sub.Events() {
			if fr, ok := e.(FindingRaised); ok {
				rep.Report(fr.Finding)
			}
			if finished, ok := e.(ScanFinished); ok {
				if finalizer, ok := rep.(report.Finalizer); ok {
					findings := finished.Findings
					if findings == nil {
						findings = rep.Findings()
					}
					if err := finalizer.Finalize(findings); err != nil {
						b.mu.Lock()
						b.reporterErr = errors.Join(b.reporterErr, err)
						b.mu.Unlock()
					}
				}
				return
			}
		}
	}()
	return sub
}

// WaitReporters waits for attached sinks to process completion or channel closure.
func (b *EventBus) WaitReporters(ctx context.Context) error {
	b.mu.RLock()
	waits := append([]chan struct{}(nil), b.reporterWaits...)
	b.mu.RUnlock()
	for _, done := range waits {
		select {
		case <-done:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.reporterErr
}

// Unsubscribe cancels an active subscription.
func (b *EventBus) Unsubscribe(sub *Subscription) {
	if sub == nil {
		return
	}

	b.mu.Lock()
	delete(b.subscribers, sub.id)
	for rep, s := range b.attachedReps {
		if s == sub {
			delete(b.attachedReps, rep)
		}
	}
	b.mu.Unlock()

	sub.close()
}

// Publish applies backpressure when a bounded critical queue is full. A closed
// subscriber is reported to the caller; ephemeral events may still be dropped.
func (b *EventBus) Publish(e Event) error {
	return b.PublishContext(context.Background(), e)
}

// PublishContext bounds waits for a critical queue by the scan lifetime.
func (b *EventBus) PublishContext(ctx context.Context, e Event) error {
	if e == nil {
		return nil
	}
	if b.closed.Load() {
		if e.IsCritical() {
			b.deliveryLosses.Add(1)
			return fmt.Errorf("critical %s event published after bus closure", e.Type())
		}
		return nil
	}

	b.mu.RLock()
	subs := make([]*Subscription, 0, len(b.subscribers))
	for _, sub := range b.subscribers {
		subs = append(subs, sub)
	}
	b.mu.RUnlock()

	var publishErr error
	for _, sub := range subs {
		if sub.closed.Load() {
			continue
		}

		if e.IsCritical() {
			if err := sub.pushCritical(ctx, e); err != nil {
				b.deliveryLosses.Add(1)
				sub.dropped.Add(1)
				publishErr = errors.Join(publishErr, fmt.Errorf("critical %s event not delivered to subscriber %d: %w", e.Type(), sub.id, err))
			}
		} else {
			sub.pushEphemeral(e)
		}
	}
	return publishErr
}

// CriticalDeliveryLosses reports critical events discarded after a subscriber closed.
func (b *EventBus) CriticalDeliveryLosses() int64 { return b.deliveryLosses.Load() }

// Close gracefully closes all active subscriptions and shuts down the bus.
func (b *EventBus) Close() {
	if b.closed.Swap(true) {
		return
	}

	b.mu.Lock()
	subs := make([]*Subscription, 0, len(b.subscribers))
	for _, s := range b.subscribers {
		subs = append(subs, s)
	}
	b.subscribers = make(map[int64]*Subscription)
	b.mu.Unlock()

	for _, s := range subs {
		s.close()
	}
}

// Events returns the readable channel of events for this subscription.
func (s *Subscription) Events() <-chan Event {
	return s.outChan
}

// Close terminates this subscription and drains resources.
func (s *Subscription) Close() {
	if s.bus != nil {
		s.bus.Unsubscribe(s)
	} else {
		s.close()
	}
}

func (s *Subscription) pushCritical(ctx context.Context, e Event) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	select {
	case s.critSlots <- struct{}{}:
	case <-s.done:
		return fmt.Errorf("subscription closed")
	case <-ctx.Done():
		return ctx.Err()
	}
	s.critMu.Lock()
	if s.closed.Load() || s.sealed {
		s.critMu.Unlock()
		<-s.critSlots
		return fmt.Errorf("subscription closed")
	}
	s.critQueue = append(s.critQueue, e)
	s.critMu.Unlock()

	select {
	case s.notifyCh <- struct{}{}:
	default:
	}
	return nil
}

func (s *Subscription) pushEphemeral(e Event) {
	select {
	case s.ephemCh <- e:
	default:
		// Lagging subscriber: drop ephemeral event without blocking scanner
	}
}

func (s *Subscription) dispatchLoop() {
	defer close(s.dispatchDone)
	defer close(s.outChan)

	for {
		// 1. Drain critical queue first
		s.critMu.Lock()
		if len(s.critQueue) > 0 {
			item := s.critQueue[0]
			s.critQueue[0] = nil
			s.critQueue = s.critQueue[1:]
			s.critMu.Unlock()
			<-s.critSlots

			select {
			case s.outChan <- item:
			case <-s.done:
				s.dropped.Add(1)
				if s.bus != nil {
					s.bus.deliveryLosses.Add(1)
				}
				s.drainRemainingCritical()
				return
			}
			continue
		}
		if s.sealed {
			s.critMu.Unlock()
			return
		}
		s.critMu.Unlock()

		// 2. Wait for next critical notification, ephemeral event, or termination
		select {
		case <-s.notifyCh:
			// Critical item queued, loop back immediately
			continue
		case ephemItem, ok := <-s.ephemCh:
			if !ok {
				return
			}
			// Attempt delivering ephemeral event without blocking
			select {
			case s.outChan <- ephemItem:
			case <-s.done:
				s.drainRemainingCritical()
				return
			default:
				// outChan occupied; drop ephemeral item to preserve room for critical items
			}
		case <-s.done:
			s.drainRemainingCritical()
			return
		}
	}
}

func (s *Subscription) drainRemainingCritical() {
	s.critMu.Lock()
	defer s.critMu.Unlock()
	for range s.critQueue {
		<-s.critSlots
		s.dropped.Add(1)
		if s.bus != nil {
			s.bus.deliveryLosses.Add(1)
		}
	}
	s.critQueue = nil
}

func (s *Subscription) DroppedCritical() int64 {
	return s.dropped.Load()
}

// Shutdown seals publishing and drains queued critical events to active readers.
// Cancellation aborts pending dispatch and reports the undelivered event count.
func (b *EventBus) Shutdown(ctx context.Context) error {
	b.closed.Store(true)
	b.mu.Lock()
	subs := make([]*Subscription, 0, len(b.subscribers))
	for _, sub := range b.subscribers {
		subs = append(subs, sub)
	}
	b.subscribers = make(map[int64]*Subscription)
	b.mu.Unlock()
	for _, sub := range subs {
		sub.critMu.Lock()
		sub.sealed = true
		sub.critMu.Unlock()
		select {
		case sub.notifyCh <- struct{}{}:
		default:
		}
	}
	var shutdownErr error
	for _, sub := range subs {
		select {
		case <-sub.dispatchDone:
		case <-ctx.Done():
			sub.close()
			shutdownErr = ctx.Err()
		}
	}
	if lost := b.CriticalDeliveryLosses(); lost > 0 {
		shutdownErr = errors.Join(shutdownErr, fmt.Errorf("%d critical event delivery failure(s)", lost))
	}
	return errors.Join(shutdownErr, b.WaitReporters(ctx))
}

func (s *Subscription) close() {
	s.closeOnce.Do(func() {
		s.closed.Store(true)
		close(s.done)
	})
	<-s.dispatchDone
}
