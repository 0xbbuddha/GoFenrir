package acl

import "testing"

func TestWellKnownName(t *testing.T) {
	cases := map[string]string{
		"S-1-5-21-4004268425-1096578994-4009567302-519": "Enterprise Admins",
		"S-1-5-21-4004268425-1096578994-4009567302-498": "Enterprise Read-only Domain Controllers",
		"S-1-5-21-3340057587-779063173-2816286577-512":  "Domain Admins",
		"S-1-5-21-3340057587-779063173-2816286577-1108": "", // normal user RID, not well-known
		"S-1-5-32-544": "", // builtin, not domain-relative
		"not-a-sid":    "",
	}
	for sid, want := range cases {
		if got := wellKnownName(sid); got != want {
			t.Errorf("wellKnownName(%q) = %q, want %q", sid, got, want)
		}
	}
}
