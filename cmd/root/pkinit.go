package root

var (
	ldapCertPath string
	ldapKeyPath  string
)

// Registered from a dedicated init so the PKINIT flags live outside ldap.go's
// flag block (keeps feature branches from colliding there).
func init() {
	ldapCmd.Flags().StringVar(&ldapCertPath, "cert", "", "PEM certificate for PKINIT (certificate auth, e.g. from an ADCS/ESC attack); implies -k")
	ldapCmd.Flags().StringVar(&ldapKeyPath, "key", "", "PEM private key matching --cert")
	for _, f := range []string{"cert", "key"} {
		ldapCmd.Flags().SetAnnotation(f, "group", []string{"Authentication"})
	}
}
