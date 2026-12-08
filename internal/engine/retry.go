package engine

import (
	"context"
	"errors"
	"net"
	"net/http"
)

type retryingRequester struct {
	next        Requester
	limiter     Limiter
	maxAttempts int
}

func (r retryingRequester) Do(ctx context.Context, req Request) (*Response, error) {
	var lastErr error
	var lastResp *Response

	for attempt := 0; attempt < r.maxAttempts; attempt++ {
		if r.limiter != nil {
			if err := r.limiter.Wait(ctx); err != nil {
				return nil, err
			}
		}

		resp, err := r.next.Do(ctx, req)
		if err == nil && resp != nil && !retryableStatus(resp.StatusCode) {
			return resp, nil
		}
		if err == nil {
			lastResp = resp
			continue
		}
		lastErr = err
		// A timeout usually repeats; retrying it only multiplies the wait
		// (and would distort time-based checks).
		var netErr net.Error
		if errors.As(err, &netErr) && netErr.Timeout() {
			break
		}
		if ctx.Err() != nil {
			break
		}
	}

	if lastResp != nil {
		return lastResp, nil
	}
	if lastErr == nil {
		lastErr = errors.New("request failed after retries")
	}
	return nil, lastErr
}

func retryableStatus(status int) bool {
	return status == http.StatusTooManyRequests || status >= 500
}
