// Command vulncheck-test is for checking the Vulnerabilities workflow only, and is not merged.
// It calls code with a known vulnerability (GO-2020-0017).
package main

import (
	jwt "github.com/dgrijalva/jwt-go"
)

func main() {
	jwt.MapClaims{}.VerifyAudience("a", true)
}
