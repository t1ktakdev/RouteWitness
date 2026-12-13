import json

from routewitness.cli import main
from routewitness.demo import generate
from routewitness.reports import sanitize
from routewitness.storage import Store


def test_show_sanitized_matches_saved_projection_without_writing(tmp_path, capsys):
    folder = generate(Store(tmp_path))
    initial = {f.name: f.read_bytes() for f in folder.iterdir()}
    command = ["show", folder.name, "--data-dir", str(tmp_path), "--json"]
    assert main(command) == 0
    raw = json.loads(capsys.readouterr().out)
    assert raw["samples"][0]["network"]["interface"] == "demo-wifi"
    assert main([*command, "--sanitized"]) == 0
    output = capsys.readouterr()
    assert not output.err
    assert json.loads(output.out) == json.loads(initial["shareable.json"])
    assert "demo-wifi" not in output.out and "192.168.1.1" not in output.out
    assert {f.name: f.read_bytes() for f in folder.iterdir()} == initial


def test_aliases_keep_namespace_and_first_seen_order(tmp_path):
    store = Store(tmp_path)
    source = store.load(generate(store).name)
    source.samples[0].network.routes = ["first", "second", "first"]
    source.samples[1].network.routes = ["second", "third"]
    source.samples[1].network.addresses = ["first"]
    safe = sanitize(source)
    assert safe.samples[0].network.routes == ["route-1", "route-2", "route-1"]
    assert safe.samples[1].network.routes == ["route-2", "route-3"]
    assert safe.samples[1].network.addresses == ["local-address-2"]
    assert source.samples[1].network.routes == ["second", "third"]
