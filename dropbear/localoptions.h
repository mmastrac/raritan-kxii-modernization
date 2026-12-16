/* Everything lives in /tmp, which is RAM on the KX II. Nothing defaults to a persistent path. */
#define KXII_DIR "/tmp/dropbear-modern"
#define RSA_PRIV_FILENAME KXII_DIR "/rsa_host_key"
#define ECDSA_PRIV_FILENAME KXII_DIR "/ecdsa_host_key"
#define ED25519_PRIV_FILENAME KXII_DIR "/ed25519_host_key"
#define DROPBEAR_PIDFILE KXII_DIR "/pid"
#define DROPBEAR_DEFPORT "2222"

/* Lets `scp -O` find our scp; the stock firmware has none. */
#define DEFAULT_ROOT_PATH "/usr/sbin:/usr/bin:/sbin:/bin:" KXII_DIR "/bin"

/* The stock /etc/passwd has many root-equivalent accounts, so allow keys only. */
#define DROPBEAR_SVR_PASSWORD_AUTH 0

#define DROPBEAR_REEXEC 0      /* needs newer kernel features */
#define INETD_MODE 1           /* -i: one process per connection, started by the stock inetd */
#define DROPBEAR_SFTPSERVER 0
