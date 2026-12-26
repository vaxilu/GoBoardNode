package xray

import (
	"context"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/transport"
	"golang.org/x/time/rate"
)

// newLimiter 的 mbps 为 0 时不限速。
func newLimiter(mbps int) *rate.Limiter {
	if mbps <= 0 {
		return nil
	}
	const bytesPerMbps = 1_000_000 / 8
	return rate.NewLimiter(rate.Limit(mbps*bytesPerMbps), mbps*bytesPerMbps)
}

type limits struct {
	ctx      context.Context
	limiters []*rate.Limiter
}

func (l limits) wrap(link *transport.Link) *transport.Link {
	if len(l.limiters) == 0 {
		return link
	}
	return &transport.Link{Reader: &limitedReader{link.Reader, l}, Writer: &limitedWriter{link.Writer, l}}
}

func (l limits) wait(n int) error {
	for _, limiter := range l.limiters {
		// WaitN 一次不能超过桶的容量
		for rest := n; rest > 0; rest -= limiter.Burst() {
			if err := limiter.WaitN(l.ctx, min(rest, limiter.Burst())); err != nil {
				return err
			}
		}
	}
	return nil
}

type limitedReader struct {
	buf.Reader
	limits limits
}

func (r *limitedReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	mb, err := r.Reader.ReadMultiBuffer()
	if waitErr := r.limits.wait(int(mb.Len())); waitErr != nil {
		buf.ReleaseMulti(mb)
		return nil, waitErr
	}
	return mb, err
}

func (r *limitedReader) Interrupt() { common.Interrupt(r.Reader) }

type limitedWriter struct {
	buf.Writer
	limits limits
}

func (w *limitedWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	if err := w.limits.wait(int(mb.Len())); err != nil {
		buf.ReleaseMulti(mb)
		return err
	}
	return w.Writer.WriteMultiBuffer(mb)
}

func (w *limitedWriter) Close() error { return common.Close(w.Writer) }
func (w *limitedWriter) Interrupt()   { common.Interrupt(w.Writer) }
