# debian-update
- Debian 13/testing/sid ingen dnf/pacman
- Små unified diffs. Ikke refaktorer hele treet.
- Ikke kjør sudo, apt-upgrade, tar -C, dkms, dracut, mokutil uten at jeg har gitt eksplisitt tillatelse på mitt system.
- Bruker limer inn og bygger/installerer med kodebit i terminalen
- Behold ser -euo pipefail og eksisterende modulgrenser
i18n: nye strenger i locales/en.json + nb.json minimum
- endringer i kode må verifiseres/testes for å forsikre om at funksjonen fremdeles er tilstede
