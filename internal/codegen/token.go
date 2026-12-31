package codegen

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
)

// ManageToken works out a link's manage token from the idempotency key it was
// created with. The same key and code always give the same token, so it can be
// sent again if the first reply was lost, without ever being stored. Working
// it out takes both the client's key and CODEGEN_KEY.
func (g *Generator) ManageToken(idempotencyKey, code string) string {
	mac := hmac.New(sha256.New, g.tokenKey)
	// Both have a fixed length, so no two pairs join into the same text.
	_, _ = mac.Write([]byte(idempotencyKey + code))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}
