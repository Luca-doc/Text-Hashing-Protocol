"""
Salt3 — Deterministic CSPRNG Salted SHA3-256 Hasher
Formula: SHA3-256(salt + data)
Salt specification: 100-digit decimal string (0-9) generated via OS CSPRNG (~332 bits of entropy).
"""

from dataclasses import dataclass
import hashlib
import secrets
import string
import sys

SALT_LENGTH: int = 100
DIGITS_ALPHABET: str = string.digits


class Salt3Error(Exception):
    """Eccezione base per errori durante la generazione del salt o l'hashing."""


class EmptyInputError(Salt3Error):
    """Sollevata quando l'utente inserisce un input vuoto."""


class SaltGenerationError(Salt3Error):
    """Sollevata se il salt generato non rispetta i requisiti crittografici."""


@dataclass(frozen=True)
class HashResult:
    """Contenitore immutabile per il risultato dell'operazione."""
    salt: str
    digest: str
    algorithm: str = "SHA3-256"
    entropy_bits: float = 332.19


class Salt3Hasher:
    """Gestisce la generazione sicura del salt e il calcolo dell'hash SHA3-256(salt + data)."""

    def __init__(self, salt_length: int = SALT_LENGTH) -> None:
        if salt_length != 100:
            raise ValueError("La lunghezza del salt è fissata per specifica a 100 cifre.")
        self.salt_length = salt_length

    def _generate_csprng_salt(self) -> str:
        """Genera un salt di 100 cifre (0-9) utilizzando il CSPRNG del sistema operativo."""
        salt_chars = [secrets.choice(DIGITS_ALPHABET) for _ in range(self.salt_length)]
        salt = "".join(salt_chars)

        # Validazione di sicurezza interna del salt appena generato
        if len(salt) != self.salt_length or not salt.isdigit():
            raise SaltGenerationError("Errore critico: formato del salt non valido.")

        # Controllo anti-degenerazione (evita sequenze tutte identiche, es. '000...0')
        if len(set(salt)) < 2:
            raise SaltGenerationError("Errore critico: entropia del salt insufficiente.")

        return salt

    @staticmethod
    def _wipe_bytearray(buffer: bytearray) -> None:
        """Sovrascrive con zeri un buffer mutabile in memoria (best-effort)."""
        for i in range(len(buffer)):
            buffer[i] = 0

    def hash_text(self, text: str) -> HashResult:
        """
        Valida il testo, genera automaticamente un salt a 100 cifre
        e calcola SHA3-256(salt + text).
        """
        if not text:
            raise EmptyInputError("Il testo da hashare non può essere vuoto.")

        salt = self._generate_csprng_salt()

        # Costruzione del payload mutabile per pulizia finale della memoria
        payload_buffer = bytearray((salt + text).encode("utf-8"))
        try:
            digest = hashlib.sha3_256(payload_buffer).hexdigest()
        finally:
            self._wipe_bytearray(payload_buffer)

        return HashResult(salt=salt, digest=digest)


def read_user_input() -> str:
    """Legge il testo dall'utente gestendo interruzioni da tastiera in modo pulito."""
    try:
        return input("Inserisci il testo: ")
    except (KeyboardInterrupt, EOFError):
        print("\nOperazione annullata dall'utente.", file=sys.stderr)
        sys.exit(130)


def main() -> None:
    hasher = Salt3Hasher()
    user_text = read_user_input()

    try:
        result = hasher.hash_text(user_text)
    except Salt3Error as err:
        print(f"\n[ERRORE] {err}", file=sys.stderr)
        sys.exit(1)

    print("\n" + "=" * 68)
    print(f"ALGORITMO : {result.algorithm} | Formula: SHA3-256(salt + data)")
    print(f"ENTROPIA  : ~{result.entropy_bits} bit ({SALT_LENGTH} cifre decimali CSPRNG)")
    print("=" * 68)
    print(f"\nSALT (100 cifre):\n{result.salt}")
    print(f"\nSHA3-256:\n{result.digest}\n")


if __name__ == "__main__":
    main()
