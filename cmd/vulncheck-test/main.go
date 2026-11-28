// Command vulncheck-test is for checking the Vulnerabilities workflow only, and is not merged.
// It imports a package with a known vulnerability (GO-2020-0017) without calling its vulnerable
// code.
package main

import (
	_ "github.com/dgrijalva/jwt-go"
)

func main() {}
