package waf

import "testing"

func TestBlocked(t *testing.T) {
	cases := []struct {
		status int
		body   string
		want   bool
	}{
		{200, "Hacking attempt detected and logged.<br />Have a nice day.", true},
		{403, "<title>Attention Required! | Cloudflare</title>", true},
		{403, "Forbidden", false},
		{200, "<html>normal page about web application firewall products " + string(make([]byte, 3000)) + "</html>", false},
	}
	for _, c := range cases {
		if got := Blocked(c.status, c.body); got != c.want {
			t.Errorf("Blocked(%d, %.40q) = %v, want %v", c.status, c.body, got, c.want)
		}
	}
}
