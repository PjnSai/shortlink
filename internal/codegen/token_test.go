package codegen

import (
	"encoding/base64"
	"testing"
)

func TestManageToken(t *testing.T) {
	const key, code = "8e03978e-40d5-43e8-bc93-6894a57f9324", "abc1234"
	g := newGen(t, testKey(1))
	token := g.ManageToken(key, code)

	if raw, err := base64.RawURLEncoding.Strict().DecodeString(token); err != nil || len(raw) != 32 {
		t.Errorf("token %q isn't 32 bytes in base64url", token)
	}
	if newGen(t, testKey(1)).ManageToken(key, code) != token {
		t.Error("the same key and code gave another token")
	}
	for name, other := range map[string]string{
		"another code":            g.ManageToken(key, "abc1235"),
		"another client key":      g.ManageToken("1b4e28ba-2fa1-41d2-883f-0016d3cca427", code),
		"another CODEGEN_KEY":     newGen(t, testKey(2)).ManageToken(key, code),
		"nothing from the client": g.ManageToken("", code),
	} {
		if other == token {
			t.Errorf("%s gave the same token", name)
		}
	}
}
