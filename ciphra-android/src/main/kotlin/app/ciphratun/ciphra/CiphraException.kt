package app.ciphratun.ciphra

/** An error reported by the Ciphra engine (bad SQL, wrong passphrase, I/O). */
class CiphraException(message: String) : Exception(message)
