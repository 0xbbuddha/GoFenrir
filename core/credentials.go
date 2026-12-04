package core

import (
	"fmt"
	"os"
	"strings"
)

// Credential holds authentication information for one attempt.
type Credential struct {
	Username string
	Password string
	Hash     string
}

// ParseCredentials builds all credential combinations from the provided inputs.
// Each input can be a literal value, a file path, or an @file reference.
// If hash is set, it is used for all users (password ignored).
// Otherwise builds a Cartesian product of users × passwords, or, when
// noBruteforce is set, pairs them line by line (user[i] with password[i],
// up to the shorter list).
func ParseCredentials(username, password, hash string, noBruteforce bool) ([]Credential, error) {
	users, err := parseWordlist(username)
	if err != nil {
		return nil, fmt.Errorf("username: %w", err)
	}

	if hash != "" {
		creds := make([]Credential, len(users))
		for i, u := range users {
			creds[i] = Credential{Username: u, Hash: hash}
		}
		return creds, nil
	}

	passwords, err := parseWordlist(password)
	if err != nil {
		return nil, fmt.Errorf("password: %w", err)
	}

	if noBruteforce {
		n := len(users)
		if len(passwords) < n {
			n = len(passwords)
		}
		creds := make([]Credential, n)
		for i := 0; i < n; i++ {
			creds[i] = Credential{Username: users[i], Password: passwords[i]}
		}
		return creds, nil
	}

	creds := make([]Credential, 0, len(users)*len(passwords))
	for _, u := range users {
		for _, p := range passwords {
			creds = append(creds, Credential{Username: u, Password: p})
		}
	}
	return creds, nil
}

// parseWordlist returns the input as a slice.
// If it starts with \@, the leading \ is stripped and the rest is taken
// literally (use this for a value that really starts with @).
// If it starts with @, treats the rest as a file path.
// If it's an existing file path, reads it line by line.
// Otherwise returns [input].
// ReadWordlist expands a wordlist input (a literal value, a file path, or an
// @file reference) to its entries, like the -p/-u handling.
func ReadWordlist(input string) ([]string, error) { return parseWordlist(input) }

func parseWordlist(input string) ([]string, error) {
	if strings.HasPrefix(input, `\@`) {
		return []string{input[1:]}, nil
	}
	if strings.HasPrefix(input, "@") {
		return readLines(input[1:])
	}
	if input != "" {
		if info, err := os.Stat(input); err == nil && !info.IsDir() {
			return readLines(input)
		}
	}
	return []string{input}, nil
}
