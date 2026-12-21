"""Client-side licence decisions: binding, sequence, clock, expiry, and tampering with local files."""
import json
from datetime import timedelta

import pytest
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from conftest import T0, Office, set_up
from licensing_common.crypto import b64e
from manager.guard import InstallError


# ---- customer key: created on the server, card from Innefu --------------------------------------
def test_key_created_on_server_then_card_installed(make_guard, office):
    g = make_guard()
    public, fp = g.create_customer_key()
    assert g.create_customer_key() == (public, fp)          # running it again shows the same pending key
    card, token = office.card(public)
    assert "installed" in g.install_card(token)
    assert g.evaluate().reason == "no_licence"
    assert not g.paths.pending.exists()


def test_card_for_another_key_refused(make_guard, office):
    g = make_guard()
    g.create_customer_key()
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
    from licensing_common.crypto import x25519_public_raw
    _, token = office.card(b64e(x25519_public_raw(X25519PrivateKey.generate())))
    with pytest.raises(InstallError, match="different key"):
        g.install_card(token)


def test_card_without_a_pending_key_refused(make_guard, office):
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
    from licensing_common.crypto import x25519_public_raw
    _, token = office.card(b64e(x25519_public_raw(X25519PrivateKey.generate())))
    with pytest.raises(InstallError, match="create-key"):
        make_guard().install_card(token)


def test_card_from_unknown_office_refused(make_guard):
    g = make_guard()
    public, _ = g.create_customer_key()
    _, token = Office(kid="test-kid").card(public)            # same kid, different signing key
    with pytest.raises(InstallError, match="signature"):
        g.install_card(token)


def test_edited_card_refused(make_guard, office):
    g = make_guard()
    public, _ = g.create_customer_key()
    _, token = office.card(public)
    prefix, payload, sig = token.split(".")
    from licensing_common.crypto import b64d
    body = json.loads(b64d(payload))
    body["customer_name"] = "Someone Else"
    with pytest.raises(InstallError):
        g.install_card(".".join([prefix, b64e(json.dumps(body).encode()), sig]))


def test_create_key_refused_once_set_up(installed):
    g, _ = installed
    with pytest.raises(InstallError, match="rotate-key"):
        g.create_customer_key()


# ---- second server of the same customer: on-site export and import --------------------------------
def test_export_then_import_on_a_second_server(installed, office, tmp_path, policy, clock):
    from manager.guard import Guard
    from manager.store import Paths
    g, card = installed
    bundle, code = g.export_key()
    g2 = Guard(Paths(tmp_path / "srv2", tmp_path / "srv2b"), policy, office.keys, now_fn=clock.now, mono_fn=clock.mono)
    with pytest.raises(InstallError, match="wrong"):
        g2.import_key(bundle, "AAAAA-AAAAA-AAAAA-AAAAA")
    assert "imported" in g2.import_key(bundle, code.lower().replace("-", " "))
    g2.install_licence(office.licence(card))                  # the same licence works on both servers
    assert g.evaluate().valid and g2.evaluate().valid


def test_import_from_unknown_office_refused(make_guard):
    card, bundle, code = Office(kid="test-kid").customer()
    with pytest.raises(InstallError, match="signature"):
        make_guard().import_key(bundle, code)


def test_edited_export_refused(make_guard, office):
    card, bundle, code = office.customer()
    tampered = bundle[:-6] + ("A" if bundle[-6] != "A" else "B") + bundle[-5:]
    with pytest.raises(InstallError):
        make_guard().import_key(tampered, code)


def test_server_cannot_switch_to_another_customer(installed, office):
    g, _ = installed
    other, bundle, code = office.customer(name="Other Org")
    with pytest.raises(InstallError, match="different customer"):
        g.import_key(bundle, code)


# ---- licence install ----------------------------------------------------------------------------------
def test_valid_licence_is_active(installed):
    g, card = installed
    ev = g.evaluate()
    assert ev.state == "active" and ev.allows("argus", "analytics") and ev.allows("argus", "etl")
    assert not ev.allows("argus", "nlp") and not ev.allows("other", None)


def test_licence_for_other_customer_refused(make_guard, office):
    g = make_guard()
    card = set_up(g, office)
    other, _, _ = office.customer(name="Someone Else")
    with pytest.raises(InstallError, match="different customer"):
        g.install_licence(office.licence(other))


def test_licence_with_same_customer_id_but_other_key_refused(make_guard, office):
    g = make_guard()
    card = set_up(g, office)
    twin, _, _ = office.customer(customer_id=card.customer_id)      # same id, different key
    with pytest.raises(InstallError, match="different customer"):
        g.install_licence(office.licence(twin))


def test_edited_licence_refused(installed, office):
    g, card = installed
    token = office.licence(card, seq=2)
    prefix, payload, sig = token.split(".")
    from licensing_common.crypto import b64d
    body = json.loads(b64d(payload))
    body["expires_at"] = (T0 + timedelta(days=3650)).isoformat()
    forged = ".".join([prefix, b64e(json.dumps(body).encode()), sig])
    with pytest.raises(InstallError, match="signature"):
        g.install_licence(forged)


def test_licence_signed_by_unknown_key_refused(installed):
    g, card = installed
    with pytest.raises(InstallError, match="signature|trust"):
        g.install_licence(Office(kid="test-kid").licence(card, seq=2))


def test_older_licence_refused(installed, office, clock):
    g, card = installed
    g.install_licence(office.licence(card, seq=5))
    with pytest.raises(InstallError, match="older"):
        g.install_licence(office.licence(card, seq=4))


def test_same_sequence_different_content_refused(installed, office):
    g, card = installed
    with pytest.raises(InstallError, match="same sequence"):
        g.install_licence(office.licence(card, seq=1, days=365))


def test_reinstalling_the_same_licence_is_fine(make_guard, office):
    g = make_guard()
    card = set_up(g, office)
    token = office.licence(card)
    g.install_licence(token)
    g.install_licence(token)
    assert g.evaluate().valid


def test_expired_licence_cannot_be_installed(make_guard, office, clock):
    g = make_guard()
    card = set_up(g, office)
    clock.advance(days=200)
    with pytest.raises(InstallError, match="expired"):
        g.install_licence(office.licence(card))


# ---- clock -------------------------------------------------------------------------------------------
def test_clock_before_issue_date_blocks_install(make_guard, office, clock):
    g = make_guard()
    card = set_up(g, office)
    clock.set_wall(T0 - timedelta(days=2))
    with pytest.raises(InstallError, match="earlier"):
        g.install_licence(office.licence(card))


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
    g, card = installed
    clock.advance(days=120)
    assert g.evaluate().reason == "expired"
    g.install_licence(office.licence(card, seq=2, issued=clock.now() - timedelta(minutes=1), days=365))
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
    e["detail"]["customer_id"] = "x"
    lines[0] = json.dumps(e)
    g.paths.audit.write_text("\n".join(lines) + "\n")
    assert g.evaluate().reason == "audit_tampered"


def test_truncated_audit_log_detected(installed):
    g, _ = installed
    lines = g.paths.audit.read_text().splitlines()
    g.paths.audit.write_text("\n".join(lines[:-1]) + "\n")
    assert g.evaluate().reason == "audit_mismatch"


def test_swapping_the_licence_file_detected(installed, office):
    g, card = installed
    import os
    from manager.store import _chattr
    _chattr("-i", g.paths.licence)            # what a root attacker would do first
    os.chmod(g.paths.licence, 0o644)
    g.paths.licence.write_text(office.licence(card, seq=9, days=365) + "\n")
    assert g.evaluate().reason == "licence_file_changed"


def test_licence_file_is_read_only(installed):
    g, _ = installed
    assert (g.paths.licence.stat().st_mode & 0o222) == 0


def test_replacing_customer_private_key_detected(installed):
    g, _ = installed
    data = json.loads(g.paths.customer.read_text())
    from licensing_common.crypto import x25519_private_raw
    data["private_key"] = b64e(x25519_private_raw(X25519PrivateKey.generate()))
    g.paths.customer.write_text(json.dumps(data))
    assert g.evaluate().reason == "customer_mismatch"


def test_code_integrity_problem_blocks_everything(installed):
    g, _ = installed
    g.integrity_problem = "modified file: /app/manager/guard.so"
    ev = g.evaluate()
    assert ev.reason == "code_integrity" and not ev.allows("argus", "analytics")


# ---- customer key rotation ------------------------------------------------------------------------------
def test_customer_key_rotation(installed, office):
    g, card = installed
    public2, _ = g.create_customer_key(rotate=True)
    assert g.evaluate().valid                                  # old key keeps working until the new card arrives
    card2, token2 = office.card(public2, customer_id=card.customer_id, key_version=2)
    g.install_card(token2)
    assert g.evaluate().reason == "licence_invalid"           # old licence names the old key
    g.install_licence(office.licence(card2, seq=2))
    assert g.evaluate().valid
    events = [json.loads(l)["event"] for l in g.paths.audit.read_text().splitlines()]
    assert events.count("customer.installed") == 2 and "licence.installed" in events


def test_older_key_refused_after_rotation(installed, office):
    g, card = installed
    old_bundle, old_code = g.export_key()
    public2, _ = g.create_customer_key(rotate=True)
    g.install_card(office.card(public2, customer_id=card.customer_id, key_version=2)[1])
    with pytest.raises(InstallError, match="older"):
        g.import_key(old_bundle, old_code)
