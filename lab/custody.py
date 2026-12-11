"""One fictional send. See custody-trial.yml.in for the external operator sequence."""

import argparse
import base64
import hashlib
from io import BytesIO
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import tempfile
import time
from urllib.request import HTTPRedirectHandler, Request, build_opener
import zipfile


REPO = "IkerVallejo/synthetic-custody-lab"
REPO_ID = 1493044443
ACTOR_ID = 216420263
REF = "refs/heads/trial"
LEDGER_REF = "custody-ledger"
STATE_API = f"https://api.github.com/repos/{REPO}/contents/journal/state.json?ref={LEDGER_REF}"
OPERATION = "fictional-append/v1"
NAMESPACE = "synthetic-custody-lab"
ENTRY_LIMIT = 8192
ZIP_LIMIT = 2 * 1024 * 1024
ACTOR = "custodian"
OFFER = "offer.json"
RESULT = "result.json"


class Closed(ValueError):
    """Stop the operation and keep its disposition uncertain."""


def require(condition, reason):
    if not condition:
        raise Closed(reason)


def wire(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def hex_id(value, size):
    return type(value) is str and re.fullmatch(rf"[0-9a-f]{{{size}}}", value) is not None


def positive(value):
    return type(value) is int and value > 0


def parse(raw):
    require(0 < len(raw) <= ENTRY_LIMIT, "invalid envelope size")
    value = json.loads(raw)
    require(type(value) is dict and wire(value) == raw, "noncanonical envelope")
    return value


def read(path):
    with path.open("rb") as source:
        return parse(source.read(ENTRY_LIMIT + 1))


def exclusive(path, value):
    raw = wire(value)
    require(len(raw) <= ENTRY_LIMIT, "evidence budget exceeded")
    with path.open("xb") as target:
        target.write(raw)
    require(path.read_bytes() == raw, "local evidence readback mismatch")


def public_key(value):
    fields = value.strip().split()
    require(len(fields) >= 2 and fields[0] == "ssh-ed25519" and
            re.fullmatch(r"[A-Za-z0-9+/]{68}", fields[1]), "Ed25519 public key pin required")
    return " ".join(fields[:2])


def sign(key, event):
    signature = subprocess.run(
        ["ssh-keygen", "-Y", "sign", "-f", str(key), "-n", NAMESPACE],
        input=wire(event), capture_output=True, timeout=4, check=True,
    ).stdout.decode("ascii")
    return {"event": event, "signature": signature}


def verify(pin, envelope):
    require(set(envelope) == {"event", "signature"}, "bad signed envelope")
    event, signature = envelope["event"], envelope["signature"]
    require(type(event) is dict and type(signature) is str and
            len(signature) <= 1024 and signature.startswith("-----BEGIN SSH SIGNATURE-----\n"),
            "bad signature format")
    with tempfile.TemporaryDirectory() as directory:
        folder = Path(directory)
        (folder / "allowed").write_text(f"{ACTOR} {public_key(pin)}\n", encoding="ascii")
        (folder / "signature").write_text(signature, encoding="ascii")
        result = subprocess.run(
            ["ssh-keygen", "-Y", "verify", "-f", str(folder / "allowed"), "-I", ACTOR,
                                "-n", NAMESPACE, "-s", str(folder / "signature")],
            input=wire(event), capture_output=True, timeout=4,
        )
    require(result.returncode == 0, "custodian signature rejected")
    return event


def base(sha):
    require(hex_id(sha, 40), "invalid activation SHA")
    return dict(repository_id=REPO_ID, ref=REF, sha=sha, operation=OPERATION, ordinal=1)


def ready(sha):
    return base(sha) | {"state": "READY"}


def offer(sha, run, attempt, nonce):
    require(positive(run) and type(attempt) is int and attempt == 1 and hex_id(nonce, 32),
            "invalid worker identity")
    return base(sha) | dict(run=run, attempt=attempt, nonce=nonce)


def validate_offer(value):
    require(value == offer(value["sha"], value["run"], value["attempt"], value["nonce"]),
            "offer identity mismatch")


def exposure(state, request):
    validate_offer(request)
    require(state == ready(request["sha"]), "reservation already consumed or seed differs")
    return request | dict(state="EXPOSED", offer_sha256=digest(wire(request)))


def bound_offer(effect_state):
    request = {key: value for key, value in effect_state.items()
               if key not in {"state", "offer_sha256"}}
    require(exposure(ready(request["sha"]), request) == effect_state, "invalid exposure")
    return request


def write_effect(folder, request, permission, *, after_effect=None):
    """The marker precedes the effect. A replacement must call prepare afresh."""
    validate_offer(request)
    require(permission == exposure(ready(request["sha"]), request), "wrong exposure")
    require(read(folder / OFFER) == request, "offer changed on this runner")
    exclusive(folder / "spent.json", request)
    fictional = {"kind": "invented-receipt", "id": secrets.token_hex(16),
                 "text": "The lavender parcel reached the imaginary depot."}
    raw = wire(fictional)
    exclusive(folder / "effect.json", fictional)
    if after_effect is not None:
        after_effect()
    result = request | dict(original_b64=base64.b64encode(raw).decode("ascii"),
                            original_sha256=digest(raw))
    result_original(result, request)
    exclusive(folder / RESULT, result)
    return result


def result_original(result, request):
    raw = base64.b64decode(result["original_b64"], validate=True)
    value = parse(raw)
    require(set(value) == {"kind", "id", "text"} and value["kind"] == "invented-receipt" and
            value["text"] == "The lavender parcel reached the imaginary depot." and
            hex_id(value["id"], 32), "unexpected original")
    require(result == request | dict(original_b64=base64.b64encode(raw).decode("ascii"),
                                     original_sha256=digest(raw)), "result binding invalid")
    return raw


def receipt(effect_state, result, artifact_id, artifact_sha256):
    request = bound_offer(effect_state)
    result_original(result, request)
    require(positive(artifact_id) and hex_id(artifact_sha256, 64), "invalid artifact receipt")
    return effect_state | dict(state="ACK", original_sha256=result["original_sha256"],
                               result_sha256=digest(wire(result)), artifact_id=artifact_id,
                               artifact_sha256=artifact_sha256)


def check_ack(state, request, result, artifact_id, artifact_sha256):
    expected = receipt(exposure(ready(request["sha"]), request),
                       result, artifact_id, artifact_sha256)
    require(state == expected, "ACK binding invalid")


def unpack(path, member, artifact_sha256):
    require(member in {OFFER, RESULT} and hex_id(artifact_sha256, 64), "bad archive input")
    with path.open("rb") as source:
        data = source.read(ZIP_LIMIT + 1)
    require(len(data) <= ZIP_LIMIT and digest(data) == artifact_sha256, "archive size or digest invalid")
    with zipfile.ZipFile(BytesIO(data)) as archive:
        members = archive.infolist()
        require(len(members) == 1 and members[0].filename == member and
                0 < members[0].file_size <= ENTRY_LIMIT, "unexpected artifact member")
        with archive.open(members[0]) as item:
            content = parse(item.read(ENTRY_LIMIT + 1))
    if member == OFFER:
        validate_offer(content)
    return content


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def remote_state(pin, token):
    require(bool(token), "read-only job token required")
    request = Request(STATE_API, headers={"Accept": "application/vnd.github.raw+json",
                    "Authorization": "Bearer " + token, "User-Agent": NAMESPACE,
                    "Cache-Control": "no-cache", "X-GitHub-Api-Version": "2022-11-28"})
    with build_opener(NoRedirect()).open(request, timeout=5) as response:
        require(response.status == 200 and response.url == STATE_API, "GitHub read failed")
        return verify(pin, parse(response.read(ENTRY_LIMIT + 1)))


def wait_state(get_state, *, previous, wanted, deadline):
    while time.monotonic() < deadline:
        state = get_state()
        require(time.monotonic() < deadline, "deadline expired")
        if wanted(state):
            return state
        require(state == previous, "unexpected or consumed journal state")
        time.sleep(4)
    raise Closed("deadline expired")


def initialize(folder, state, sha, run, attempt):
    require(state == ready(sha), "reservation already consumed or seed differs")
    request = offer(sha, run, attempt, secrets.token_hex(16))
    folder.mkdir(mode=0o700)
    exclusive(folder / OFFER, request)
    exclusive(folder / "clock.json", {"started": time.monotonic()})


def job_identity():
    require(os.environ["GITHUB_REPOSITORY"] == REPO and
            os.environ["GITHUB_REPOSITORY_ID"] == str(REPO_ID) and
            os.environ["GITHUB_ACTOR_ID"] == str(ACTOR_ID) and
            os.environ["GITHUB_EVENT_NAME"] == "push" and os.environ["GITHUB_REF"] == REF and
            os.environ["GITHUB_REF_PROTECTED"] == "true", "wrong job identity")
    return os.environ["GITHUB_SHA"], int(os.environ["GITHUB_RUN_ID"]), int(os.environ["GITHUB_RUN_ATTEMPT"])


def worker(args):
    folder = args.folder
    sha, run, attempt = job_identity()
    pin = public_key(os.environ["CUSTODIAN_PUBLIC_KEY"])
    token = os.environ["GH_READ_TOKEN"]
    def get_state():
        return remote_state(pin, token)
    if args.phase == "prepare":
        initialize(folder, get_state(), sha, run, attempt)
        return
    request = read(folder / OFFER)
    require(request == offer(sha, run, attempt, request["nonce"]), "offer from another job")
    started = read(folder / "clock.json")["started"]
    authorization = exposure(ready(sha), request)
    if args.phase == "send":
        # A previous local attempt stops immediately, even before reading the ledger.
        require(not (folder / "spent.json").exists(), "send already attempted")
        wait_state(get_state, previous=ready(sha), wanted=lambda state: state == authorization,
                   deadline=started + 6 * 60)
        write_effect(folder, request, authorization)
        return
    result = read(folder / RESULT)
    artifact_sha256 = args.artifact_sha256.removeprefix("sha256:")
    expected = receipt(authorization, result, args.artifact_id, artifact_sha256)
    state = wait_state(get_state, previous=authorization, wanted=lambda state: state == expected,
                       deadline=started + 15 * 60)
    check_ack(state, request, result, args.artifact_id, artifact_sha256)
    print("ACK_VERIFIED")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("ready", "expose", "ack"):
        command = commands.add_parser(name)
        command.add_argument("--key", required=True, type=Path)
        command.add_argument("--out", required=True, type=Path)
        if name == "ready":
            command.add_argument("--sha", required=True)
        else:
            command.add_argument("--state", required=True, type=Path)
            command.add_argument("--input", required=True, type=Path)
        if name == "ack":
            command.add_argument("--artifact-id", required=True, type=int)
            command.add_argument("--artifact-sha256", required=True)
    command = commands.add_parser("unpack")
    command.add_argument("archive", type=Path)
    command.add_argument("member", choices=(OFFER, RESULT))
    command.add_argument("digest")
    command.add_argument("out", type=Path)
    command = commands.add_parser("worker")
    command.add_argument("phase", choices=("prepare", "send", "ack"))
    command.add_argument("folder", type=Path)
    command.add_argument("--artifact-id", type=int)
    command.add_argument("--artifact-sha256", default="")
    args = parser.parse_args(argv)
    try:
        if args.command == "unpack":
            exclusive(args.out, unpack(args.archive, args.member, args.digest))
        elif args.command == "worker":
            worker(args)
        elif args.command == "ready":
            exclusive(args.out, sign(args.key, ready(args.sha)))
        else:
            key_pin = args.key.with_name(args.key.name + ".pub").read_text(encoding="ascii")
            event = verify(key_pin, read(args.state))
            data = read(args.input)
            if args.command == "expose":
                event = exposure(event, data)
            else:
                event = receipt(event, data, args.artifact_id, args.artifact_sha256)
            exclusive(args.out, sign(args.key, event))
    except Closed as error:
        print("UNKNOWN/UNCONFIRMED:", error, file=sys.stderr)
        return 2
    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError,
            zipfile.BadZipFile):
        print("UNKNOWN/UNCONFIRMED: input, signature, I/O or GitHub read failed", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
