package securitytxt

import (
	"slices"
	"testing"
	"time"
)

func TestProblems(t *testing.T) {
	now := time.Date(2030, 6, 15, 12, 0, 0, 0, time.UTC)
	const (
		contact = "Contact: mailto:security@example.com\n"
		future  = "Expires: 2031-01-01T00:00:00Z\n"
	)

	cases := []struct {
		name string
		body string
		want []string
	}{
		{name: "valid", body: "# comment\n" + contact + future},
		{name: "valid with CRLF, BOM and odd case", body: "\ufeffCONTACT: tel:+1\r\nexpires: 2031-01-01t00:00:00z\r\n"},
		{name: "empty", want: []string{"no Contact field", "no Expires field"}},
		{name: "no contact", body: future, want: []string{"no Contact field"}},
		{name: "empty contact", body: "Contact:  \n" + future, want: []string{"no Contact field"}},
		{name: "commented contact", body: "# " + contact + future, want: []string{"no Contact field"}},
		{name: "no expires", body: contact, want: []string{"no Expires field"}},
		{name: "expired", body: contact + "Expires: 2029-01-01T00:00:00Z", want: []string{"expired on 2029-01-01"}},
		{name: "expires now", body: contact + "Expires: 2030-06-15T12:00:00Z", want: []string{"expired on 2030-06-15"}},
		{name: "offset not yet passed", body: contact + "Expires: 2030-06-15T11:00:00-02:00"},
		{name: "bad date", body: contact + "Expires: next year", want: []string{"Expires is not an RFC 3339 date"}},
		{name: "two expires", body: contact + future + future, want: []string{"more than one Expires field"}},
		{
			name: "signed",
			body: "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\n" + contact + future +
				"-----BEGIN PGP SIGNATURE-----\n\nabc\n-----END PGP SIGNATURE-----\n",
		},
		{
			name: "signed and dash escaped",
			body: "-----BEGIN PGP SIGNED MESSAGE-----\n\n- " + contact + "- " + future,
		},
		{
			name: "fields outside the signed text do not count",
			body: "-----BEGIN PGP SIGNED MESSAGE-----\nContact: x\n\n" + future +
				"-----BEGIN PGP SIGNATURE-----\n" + contact,
			want: []string{"no Contact field"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := Problems(tc.body, now); !slices.Equal(got, tc.want) {
				t.Errorf("Problems() = %q, want %q", got, tc.want)
			}
		})
	}
}
