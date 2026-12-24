"""Client-side licence decisions: machine binding, sequence, clock, expiry, and tampering with local files."""
import json
import shutil
from datetime import timedelta

import pytest

from conftest import T0, Machine, Office, set_up
from licensing_common.crypto import b64d, b64e
from licensing_common.formats import FormatError, read_server_request
from manager.guard import Guard, InstallError
from manager.store import Paths


def events(g):
    return [json.loads(l)["event"] for l in g.paths.audit.read_text().splitlines()]


def replace_and_register(g, office, server):
    """A replacement: new key on the server, change approved at the issuer under the same server id."""
    return office.bind(g.register_server(replace=True)[0], server_id=server.server_id)


# ---- registration ----------------------------------------------------------------------------------------
def test_registration_prints_the_same_request_again(make_guard):
    g = make_guard()
    request, ident = g.register_server()
    assert g.register_server()[0] == request
    assert ident.anchor == "product_uuid" and set(ident.components) == {"product_uuid", "machine_id", "mac", "disk"}
    assert g.evaluate().reason == "no_licence"


def test_request_and_key_file_hold_no_raw_identifier_or_private_key(make_guard, machine):
    g = make_guard()
    request, _ = g.register_server()
    from manager.store import read_server_key
    private = b64e(read_server_key(g.paths.server, machine.raw()))
    text = b64d(request.split(".")[1]).decode() + g.paths.server.read_text()
    assert private not in text and not any(v in text for v in machine.ids.values())


def test_machine_with_too_few_identifiers_refused(make_guard):
    with pytest.raises(InstallError, match="cannot identify"):
        make_guard(on=Machine(without=("product_uuid", "machine_id"))).register_server()
    with pytest.raises(InstallError, match="cannot identify"):
        make_guard(on=Machine(without=("product_uuid", "mac", "disk"))).register_server()


def test_request_damaged_while_copying_refused(make_guard):
    request, _ = make_guard().register_server()
    assert read_server_request(request[:60] + "\n  " + request[60:] + "\n")          # wrapped lines are fine
    for bad in (request[:-1], request.replace("INNEFU-SRV1", "INNEFU-LIC4"), request[:40] + request[41:], "", None):
        with pytest.raises(FormatError):
            read_server_request(bad)


def test_licence_before_registration_refused(make_guard, office):
    other = set_up(make_guard(), office)
    shutil.rmtree(make_guard().paths.data)
    with pytest.raises(InstallError, match="register-server"):
        make_guard().install_licence(office.licence(other))


# ---- one licence, one machine -----------------------------------------------------------------------------
def test_copied_files_do_not_work_on_another_machine(installed, make_guard):
    g, _ = installed
    assert g.evaluate().valid
    ev = make_guard(on=Machine("b")).evaluate()                  # the same files, another server
    assert ev.reason == "different_machine" and not ev.allows("argus", "analytics")


def test_licence_for_another_server_refused(installed, office, policy, clock, tmp_path):
    g, _ = installed
    g2 = Guard(Paths(tmp_path / "s2", tmp_path / "s2b"), policy, office.keys, now_fn=clock.now, mono_fn=clock.mono,
               ids_fn=Machine("b").raw)
    second = set_up(g2, office)
    with pytest.raises(InstallError, match="different server"):
        g.install_licence(office.licence(second, seq=2))
    g2.install_licence(office.licence(second))                    # each server has its own
    assert g.evaluate().valid and g2.evaluate().valid


def test_same_key_on_another_machine_refused(installed, office, make_guard, machine):
    """Even if someone re-locks the key to a second machine, the licence still names the first one's identifiers."""
    from manager.store import read_server_key, write_server_key
    g, server = installed
    b = Machine("b")
    write_server_key(g.paths.server, read_server_key(g.paths.server, machine.raw()), "product_uuid", b.raw(), "x")
    assert make_guard(on=b).evaluate().reason == "different_machine"


@pytest.mark.parametrize("name", ["machine_id", "mac", "disk"])
def test_one_changed_part_is_tolerated_and_recorded(installed, machine, clock, name):
    g, _ = installed
    machine.ids[name] = Machine("c").ids[name]
    clock.advance(minutes=1)
    ev = g.evaluate()
    assert ev.valid and ev.machine == {"matched": 3, "of": 4, "changed": [name]}
    g.evaluate()
    assert events(g).count("server.hardware_changed") == 1
    assert g.evaluate().valid


def test_two_changed_parts_are_refused(installed, machine, clock):
    g, _ = installed
    machine.ids["mac"] = "02:00:00:00:00:99"
    del machine.ids["disk"]
    clock.advance(minutes=1)
    assert g.evaluate().reason == "different_machine"


def test_the_hardware_uuid_must_always_match(installed, machine, clock):
    """A cloned virtual machine keeps its machine-id and disk contents but gets a new UUID."""
    g, _ = installed
    machine.ids["product_uuid"] = Machine("c").ids["product_uuid"]
    clock.advance(minutes=1)
    assert g.evaluate().reason == "different_machine"


def test_unreadable_uuid_blocks_and_says_why(installed, machine, clock):
    g, _ = installed
    del machine.ids["product_uuid"]
    clock.advance(minutes=1)
    assert g.evaluate().reason == "machine_id_unavailable"


def test_machine_without_a_uuid_uses_the_machine_id(make_guard, office, clock):
    m = Machine(without=("product_uuid", "disk"))
    g = make_guard(on=m)
    server = set_up(g, office)
    assert server.anchor == "machine_id" and server.threshold == 2
    g.install_licence(office.licence(server))
    assert g.evaluate().valid
    m.ids["mac"] = "02:00:00:00:00:99"                            # with only two identifiers, both must match
    clock.advance(minutes=1)
    assert g.evaluate().reason == "different_machine"


# ---- replacing the key or the machine ------------------------------------------------------------------------
def test_new_key_takes_over_with_its_licence_and_keeps_the_history(installed, office):
    g, server = installed
    server2 = replace_and_register(g, office, server)
    assert g.evaluate().valid                                    # the old licence works until the new one arrives
    g.install_licence(office.licence(server2, seq=2))
    assert g.evaluate().valid and not g.paths.pending.exists()
    assert events(g) == ["server.registered", "licence.installed", "server.key_replaced", "licence.installed"]
    with pytest.raises(InstallError, match="different server"):
        g.install_licence(office.licence(server, seq=3))          # the old key is gone


def test_moved_server_starts_new_records_after_approval(installed, office, make_guard):
    _, server = installed
    g = make_guard(on=Machine("b"))
    with pytest.raises(InstallError, match="--replace"):
        g.register_server()
    server2 = replace_and_register(g, office, server)
    assert g.evaluate().reason == "different_machine"            # the change alone gives nothing
    g.install_licence(office.licence(server2, seq=2))
    assert g.evaluate().valid and events(g)[0] == "server.key_replaced"
    assert len(list(g.paths.data.glob("*.old-*"))) == 3 and len(list(g.paths.backup_dir.glob("*.old-*"))) == 1


def test_replace_needs_an_existing_registration(make_guard):
    with pytest.raises(InstallError, match="not registered"):
        make_guard().register_server(replace=True)


def test_deleting_the_key_file_means_registering_again(installed, office, make_guard):
    g, server = installed
    g.paths.server.unlink()
    assert g.evaluate().state == "not_installed"
    server2 = set_up(g, office)                                  # a new key: the old licence does not fit it
    with pytest.raises(InstallError, match="different server"):
        g.install_licence(office.licence(server))
    g.install_licence(office.licence(server2))
    assert g.evaluate().valid


def test_licence_from_another_registration_refused(installed, office):
    g, server = installed
    renamed = server.model_copy(update={"server_id": "0" * 8 + "-0000-4000-8000-" + "0" * 12})
    with pytest.raises(InstallError, match="different registration"):
        g.install_licence(office.licence(renamed, seq=2))


# ---- licence install ----------------------------------------------------------------------------------
def test_valid_licence_is_active(installed):
    g, server = installed
    ev = g.evaluate()
    assert ev.state == "active" and ev.allows("argus", "analytics") and ev.allows("argus", "etl")
    assert not ev.allows("argus", "nlp") and not ev.allows("other", None)


def test_edited_licence_refused(installed, office):
    g, server = installed
    token = office.licence(server, seq=2)
    prefix, payload, sig = token.split(".")
    body = json.loads(b64d(payload))
    body["expires_at"] = (T0 + timedelta(days=3650)).isoformat()
    forged = ".".join([prefix, b64e(json.dumps(body).encode()), sig])
    with pytest.raises(InstallError, match="signature"):
        g.install_licence(forged)


def test_licence_signed_by_unknown_key_refused(installed):
    g, server = installed
    with pytest.raises(InstallError, match="signature|trust"):
        g.install_licence(Office(kid="test-kid").licence(server, seq=2))


def test_older_licence_refused(installed, office, clock):
    g, server = installed
    g.install_licence(office.licence(server, seq=5))
    with pytest.raises(InstallError, match="older"):
        g.install_licence(office.licence(server, seq=4))


def test_same_sequence_different_content_refused(installed, office):
    g, server = installed
    with pytest.raises(InstallError, match="same sequence"):
        g.install_licence(office.licence(server, seq=1, days=365))


def test_reinstalling_the_same_licence_is_fine(make_guard, office):
    g = make_guard()
    server = set_up(g, office)
    token = office.licence(server)
    g.install_licence(token)
    g.install_licence(token)
    assert g.evaluate().valid


def test_expired_licence_cannot_be_installed(make_guard, office, clock):
    g = make_guard()
    server = set_up(g, office)
    clock.advance(days=200)
    with pytest.raises(InstallError, match="expired"):
        g.install_licence(office.licence(server))


# ---- clock -------------------------------------------------------------------------------------------
def test_clock_before_issue_date_blocks_install(make_guard, office, clock):
    g = make_guard()
    server = set_up(g, office)
    clock.set_wall(T0 - timedelta(days=2))
    with pytest.raises(InstallError, match="earlier"):
        g.install_licence(office.licence(server))


def test_clock_moved_back_after_running_blocks(installed, make_guard, clock):
    g, _ = installed
    clock.advance(days=30)
    assert g.evaluate().valid                     # records the high-water mark
    clock.set_wall(T0 + timedelta(days=5))
    g2 = make_guard()                             # even after a restart
    assert g2.evaluate().reason == "clock_back"


def test_clock_moved_back_while_running_caught_by_monotonic_clock(installed, clock):
    g, _ = installed
    clock.advance(seconds=30)                     # too soon for a high-water write
    assert g.evaluate().valid
    clock.set_wall(clock.t - timedelta(hours=2))
    assert g.evaluate().reason == "clock_back"


def test_small_clock_correction_is_tolerated(installed, clock):
    g, _ = installed
    clock.advance(days=1)
    g.evaluate()
    clock.set_wall(clock.t - timedelta(minutes=5))
    assert g.evaluate().valid


# ---- expiry and grace -----------------------------------------------------------------------------------
def test_grace_period_then_expired(installed, clock):
    g, _ = installed
    clock.advance(days=91)
    assert g.evaluate().state == "grace"
    clock.advance(days=15)
    ev = g.evaluate()
    assert ev.state == "invalid" and ev.reason == "expired" and not ev.allows("argus", "analytics")


def test_renewal_after_expiry_restores_service(installed, office, clock):
    g, server = installed
    clock.advance(days=120)
    assert g.evaluate().reason == "expired"
    g.install_licence(office.licence(server, seq=2, issued=clock.now() - timedelta(minutes=1), days=365))
    assert g.evaluate().state == "active"


# ---- local file tampering ---------------------------------------------------------------------------------
def test_edited_state_detected(installed):
    g, _ = installed
    p = g.paths.state
    w = json.loads(p.read_text())
    body = json.loads(w["body"])
    body["high_water"] = "2020-01-01T00:00:00+00:00"
    w["body"] = json.dumps(body)
    p.write_text(json.dumps(w))
    assert g.evaluate().reason == "state_tampered"


def test_deleting_both_state_copies_blocks(installed):
    g, _ = installed
    g.paths.state.unlink()
    g.paths.backup.unlink()
    assert g.evaluate().reason == "state_missing"


def test_one_lost_state_copy_is_repaired(installed):
    g, _ = installed
    g.paths.backup.unlink()
    assert g.evaluate().valid
    assert g.paths.backup.exists()


def test_edited_audit_log_detected(installed):
    g, _ = installed
    lines = g.paths.audit.read_text().splitlines()
    e = json.loads(lines[0])
    e["detail"]["identifiers"] = ["x"]
    lines[0] = json.dumps(e)
    g.paths.audit.write_text("\n".join(lines) + "\n")
    assert g.evaluate().reason == "audit_tampered"


def test_truncated_audit_log_detected(installed):
    g, _ = installed
    lines = g.paths.audit.read_text().splitlines()
    g.paths.audit.write_text("\n".join(lines[:-1]) + "\n")
    assert g.evaluate().reason == "audit_mismatch"


def test_swapping_the_licence_file_detected(installed, office):
    g, server = installed
    import os
    from manager.store import _chattr
    _chattr("-i", g.paths.licence)            # what a root attacker would do first
    os.chmod(g.paths.licence, 0o644)
    g.paths.licence.write_text(office.licence(server, seq=9, days=365) + "\n")
    assert g.evaluate().reason == "licence_file_changed"


def test_licence_file_is_read_only(installed):
    g, _ = installed
    assert (g.paths.licence.stat().st_mode & 0o222) == 0


def test_code_integrity_problem_blocks_everything(installed):
    g, _ = installed
    g.integrity_problem = "modified file: /app/manager/guard.so"
    ev = g.evaluate()
    assert ev.reason == "code_integrity" and not ev.allows("argus", "analytics")
