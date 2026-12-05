#!/usr/bin/env python3
"""Create Intercom's permanent local APK key; secrets never enter the project."""
import hashlib
import json
import os
from pathlib import Path
import secrets
import shlex
import shutil
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ALIAS = "intercom-release"
SERVICE = "com.samhuckaby.intercom.release-signing"


def main():
    os.umask(0o077)
    if sys.platform != "darwin":
        raise ValueError("Signing setup requires macOS Keychain")
    java = Path(os.environ.get("JAVA_HOME", "/opt/homebrew/opt/openjdk@17/libexec/openjdk.jdk/Contents/Home"))
    keytool = str(java / "bin/keytool") if (java / "bin/keytool").is_file() else shutil.which("keytool")
    if not keytool:
        raise ValueError("Install JDK 17 or set JAVA_HOME")
    keystore = Path(os.environ.get("INTERCOM_RELEASE_KEYSTORE", str(Path.home() / ".android/intercom-release.p12")))
    profile_path = HERE / "intercom-release.json"
    profile = json.loads(profile_path.read_text())
    lookup = subprocess.run(["security", "find-generic-password", "-a", ALIAS, "-s", SERVICE, "-w"],
                            capture_output=True, text=True)
    if keystore.exists():
        if keystore.is_symlink() or not keystore.is_file():
            raise ValueError("Expected a regular, non-symlinked keystore")
        if lookup.returncode:
            raise ValueError("Keystore already exists; restore its original Keychain password, never replace the key")
        password = lookup.stdout.rstrip("\n")
    else:
        if profile["signerSha256"] != "SET_BY_SIGNING_SETUP" or lookup.returncode == 0:
            raise ValueError("Existing signing identity detected; restore it rather than generate a new key")
        if not keystore.parent.is_dir():
            raise ValueError("Keystore parent directory does not exist")
        password = secrets.token_urlsafe(48)
        # Persist the password before creating a key. Do not put it in argv/logs.
        saved = subprocess.run(["security", "-i"], input=f"add-generic-password -a {ALIAS} -s {SERVICE} -w {shlex.quote(password)}\n",
                               capture_output=True, text=True)
        if saved.returncode:
            raise ValueError("Could not save the signing password to Keychain")
        environment = dict(os.environ, INTERCOM_RELEASE_PASSWORD=password)
        subprocess.run([keytool, "-genkeypair", "-storetype", "PKCS12", "-keystore", str(keystore),
                        "-alias", ALIAS, "-keyalg", "RSA", "-keysize", "4096", "-validity", "10000",
                        "-dname", "CN=Huckaby Intercom, O=Huckaby Family",
                        "-storepass:env", "INTERCOM_RELEASE_PASSWORD", "-keypass:env", "INTERCOM_RELEASE_PASSWORD"],
                       env=environment, check=True)
    keystore.chmod(0o600)
    certificate = subprocess.check_output([keytool, "-exportcert", "-keystore", str(keystore), "-alias", ALIAS,
                                           "-storepass:env", "INTERCOM_RELEASE_PASSWORD"],
                                          env=dict(os.environ, INTERCOM_RELEASE_PASSWORD=password))
    fingerprint = hashlib.sha256(certificate).hexdigest()
    if profile["signerSha256"] not in ("SET_BY_SIGNING_SETUP", fingerprint):
        raise ValueError("Keystore does not match the permanently pinned certificate")
    profile["signerSha256"] = fingerprint
    profile_path.write_text(json.dumps(profile, indent=2) + "\n")
    print(f"Keystore: {keystore}\nPublic certificate SHA-256: {fingerprint}")
    print(f"Password stored in macOS Keychain: service {SERVICE}, account {ALIAS}.")
    print("Back up BOTH the keystore and password to your encrypted off-device backup/password manager.")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, subprocess.CalledProcessError) as error:
        sys.exit(f"Intercom signing setup failed: {error}")
