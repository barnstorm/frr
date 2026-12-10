#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later

"""
Verify that RFC 8202 instances sharing one physical circuit retain independent
adjacency and link-state state, and that a legacy P2P peer suppresses MI PDUs.
"""

import functools
import json
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.isisd]


def build_topo(tgen):
    tgen.add_router("r1")
    tgen.add_router("r2")
    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.gears["r2"])


@pytest.fixture(scope="module")
def tgen(request):
    tgen = Topogen(build_topo, request.module.__name__)
    tgen.start_topology()
    for router in tgen.routers().values():
        router.load_frr_config()
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


@pytest.fixture(autouse=True)
def skip_on_failure(tgen):
    if tgen.routers_have_failure():
        pytest.skip("skipped because of previous test failure")


def _neighbor_states(router):
    output = json.loads(router.vtysh_cmd("show isis neighbor json"))
    return {
        area["area"]: sorted(
            circuit["state"]
            for circuit in area.get("circuits", [])
            if circuit.get("interface") == "{}-eth0".format(router.name)
        )
        for area in output.get("areas", [])
    }


def _database(router):
    output = json.loads(router.vtysh_cmd("show isis database json"))
    return {
        area["area"]["name"]: {
            lsp["lsp"]["id"]
            for level in area.get("levels", [])
            if level.get("id") == 2
            for lsp in level.get("lsps", [])
            if not str(lsp.get("holdtime", "")).startswith("(")
        }
        for area in output.get("areas", [])
    }


def _check_converged(tgen, p2p=False):
    expected_neighbors = {"CORE": ["Up"], "APP": ["Up"]}
    expected_nodes = {"r1.00-00", "r2.00-00"}
    for router in tgen.routers().values():
        neighbors = _neighbor_states(router)
        if neighbors != expected_neighbors:
            return "{} neighbors: {}".format(router.name, neighbors)
        database = _database(router)
        if set(database) != {"CORE", "APP"}:
            return "{} database: {}".format(router.name, database)
        for area, lsps in database.items():
            if not expected_nodes.issubset(lsps):
                return "{} {} missing node LSPs: {}".format(router.name, area, lsps)
            if p2p and lsps != expected_nodes:
                return "{} {} P2P database: {}".format(router.name, area, lsps)
            if not p2p and (
                len(lsps) != 3
                or len([lsp for lsp in lsps if lsp not in expected_nodes]) != 1
            ):
                return "{} {} LAN database: {}".format(router.name, area, lsps)
    return None


def test_lan_instance_isolation(tgen):
    test_func = functools.partial(_check_converged, tgen)
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
    assert result is None, result

    for router in tgen.routers().values():
        summary = json.loads(router.vtysh_cmd("show isis summary json"))
        iids = {
            area["area"]: area["iid"] for area in summary["vrfs"][0]["areas"]
        }
        assert iids == {"CORE": 0, "APP": 42}
        assert all(area["itid"] == 0 for area in summary["vrfs"][0]["areas"])

        for command in ("show isis interface json", "show isis neighbor json"):
            output = json.loads(router.vtysh_cmd(command))
            assert {area["area"]: area["itid"] for area in output["areas"]} == {
                "CORE": 0,
                "APP": 0,
            }

        database = json.loads(router.vtysh_cmd("show isis database json"))
        assert {
            area["area"]["name"]: area["area"]["itid"]
            for area in database["areas"]
        } == {"CORE": 0, "APP": 0}

def _check_p2p(tgen):
    for router in tgen.routers().values():
        output = json.loads(router.vtysh_cmd("show isis interface json"))
        types = {
            area["area"]: [
                circuit["interface"]["type"]
                for circuit in area.get("circuits", [])
            ]
            for area in output.get("areas", [])
        }
        if types != {"CORE": ["p2p"], "APP": ["p2p"]}:
            return "{} circuit types: {}".format(router.name, types)
    return _check_converged(tgen, p2p=True)


def test_p2p_instance_isolation(tgen):
    for name, router in tgen.routers().items():
        router.vtysh_cmd(
            "configure terminal\ninterface {}-eth0\nisis network point-to-point".format(
                name
            )
        )

    _, result = topotest.run_and_expect(
        functools.partial(_check_p2p, tgen), None, count=60, wait=1
    )
    assert result is None, result


def _app_ii_h_tx(router):
    output = json.loads(router.vtysh_cmd("show isis summary json"))
    area = next(
        area
        for area in output["vrfs"][0]["areas"]
        if area["area"] == "APP"
    )
    return area.get("tx-pdu-type", {}).get("p2p-iih", 0)


def _check_legacy_result(r1):
    neighbors = _neighbor_states(r1)
    if neighbors.get("CORE") != ["Up"]:
        return "standard adjacency is not up: {}".format(neighbors)
    if neighbors.get("APP"):
        return "nonzero instance adjacency remains: {}".format(neighbors)
    return None


def test_legacy_p2p_suppression(tgen):
    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]

    r2.vtysh_cmd("configure terminal\nno router isis APP")
    _, result = topotest.run_and_expect(
        functools.partial(_check_legacy_result, r1), None, count=40, wait=0.5
    )
    assert result is None, result

    before = _app_ii_h_tx(r1)
    for _ in range(12):
        topotest.sleep(1)
        if _app_ii_h_tx(r1) != before:
            pytest.fail("IID 42 continued transmitting after legacy peer detection")
