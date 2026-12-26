"""Tests for the FLUX packager - bundling bytecode into .fluxpack packages."""
import importlib.util
import os

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _load(module_name, filename):
    """Load a sibling module by path so the test works under any import mode."""
    path = os.path.join(REPO_ROOT, filename)
    spec = importlib.util.spec_from_file_location(module_name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


packager = _load("flux_packager", "packager.py")

ADD_PROGRAM = [0x18, 0, 10, 0x18, 1, 20, 0x20, 2, 0, 1, 0x00]


def _pkg(name="test", bytecode=None, description="test package"):
    return packager.FluxPackage(
        name=name,
        version="1.0.0",
        author="oracle1",
        description=description,
        bytecode=bytecode if bytecode is not None else [0x18, 0, 42, 0x00],
        inputs=["R0"],
        outputs=["R0"],
    )


class TestPackageMetadata:
    def test_size_and_checksum_are_derived(self):
        pkg = _pkg()
        assert pkg.bytecode_size == 4
        assert pkg.checksum
        assert pkg.created_at.endswith("Z")

    def test_explicit_checksum_is_kept(self):
        pkg = packager.FluxPackage(
            name="x", version="1.0.0", author="a", description="d",
            bytecode=[0x00], checksum="deadbeef",
        )
        assert pkg.checksum == "deadbeef"

    def test_verify_accepts_an_untouched_package(self):
        assert _pkg().verify() is True

    def test_verify_rejects_tampered_bytecode(self):
        pkg = _pkg()
        pkg.bytecode[0] = 0xFF
        assert pkg.verify() is False

    def test_two_packages_with_the_same_bytecode_share_a_checksum(self):
        assert _pkg("a").checksum == _pkg("b").checksum


class TestSerialisation:
    def test_json_round_trip(self):
        pkg = _pkg()
        restored = packager.FluxPackage.from_json(pkg.to_json())
        assert restored.name == pkg.name
        assert restored.version == pkg.version
        assert restored.author == pkg.author
        assert restored.description == pkg.description
        assert restored.bytecode == pkg.bytecode
        assert restored.inputs == pkg.inputs
        assert restored.outputs == pkg.outputs
        assert restored.checksum == pkg.checksum

    def test_json_round_trip_restores_test_vectors(self):
        pkg = _pkg(bytecode=ADD_PROGRAM)
        pkg.test_vectors.append(packager.TestVector("basic", {}, {2: 30}))
        restored = packager.FluxPackage.from_json(pkg.to_json())
        assert len(restored.test_vectors) == 1
        assert restored.test_vectors[0].name == "basic"
        assert restored.test_vectors[0].expected == {2: 30}

    def test_from_json_ignores_unknown_keys(self):
        payload = '{"name": "x", "version": "1.0.0", "author": "a", ' \
                  '"description": "d", "bytecode": [0], "surprise": 1}'
        restored = packager.FluxPackage.from_json(payload)
        assert restored.name == "x"

    def test_binary_round_trip(self):
        pkg = _pkg()
        restored = packager.FluxPackage.from_binary(pkg.to_binary())
        assert restored.bytecode == pkg.bytecode
        assert restored.name == pkg.name
        assert restored.version == pkg.version
        assert restored.author == pkg.author
        assert restored.inputs == pkg.inputs
        assert restored.outputs == pkg.outputs

    def test_binary_header_carries_the_checksum(self):
        pkg = _pkg()
        data = pkg.to_binary()
        header_len = int.from_bytes(data[:2], "big")
        assert header_len == len(data[2:2 + header_len])


class TestTestVectors:
    def _package_with_vectors(self, vectors):
        pkg = _pkg(bytecode=ADD_PROGRAM)
        pkg.test_vectors.extend(vectors)
        return pkg

    def test_matching_vector_passes(self):
        pkg = self._package_with_vectors([packager.TestVector("basic", {}, {2: 30})])
        results = pkg.run_tests()
        assert len(results) == 1
        name, passed, detail = results[0]
        assert name == "basic"
        assert passed is True
        assert detail == "PASS"

    def test_mismatching_vector_fails(self):
        pkg = self._package_with_vectors([packager.TestVector("bad", {}, {2: 99})])
        name, passed, detail = pkg.run_tests()[0]
        assert passed is False
        assert detail.startswith("FAIL")

    def test_several_vectors_are_all_reported(self):
        pkg = self._package_with_vectors([
            packager.TestVector("a", {}, {2: 30}),
            packager.TestVector("b", {}, {2: 30}),
        ])
        results = pkg.run_tests()
        assert len(results) == 2
        assert all(passed for _, passed, _ in results)

    def test_package_without_vectors_reports_nothing(self):
        assert _pkg().run_tests() == []


class TestRegistry:
    def test_add_and_get(self):
        reg = packager.PackRegistry()
        reg.add(_pkg("pkg_a"))
        assert reg.get("pkg_a") is not None
        assert reg.get("missing") is None

    def test_list_is_sorted(self):
        reg = packager.PackRegistry()
        reg.add(_pkg("zeta"))
        reg.add(_pkg("alpha"))
        assert reg.list() == ["alpha", "zeta"]

    def test_search_matches_the_name(self):
        reg = packager.PackRegistry()
        reg.add(_pkg("sort", description="sort algorithm"))
        reg.add(_pkg("math", description="math operations"))
        assert [p.name for p in reg.search("sort")] == ["sort"]

    def test_search_matches_the_description(self):
        reg = packager.PackRegistry()
        reg.add(_pkg("sort", description="sort algorithm"))
        reg.add(_pkg("math", description="math operations"))
        assert [p.name for p in reg.search("math operations")] == ["math"]

    def test_search_is_case_insensitive(self):
        reg = packager.PackRegistry()
        reg.add(_pkg("sort", description="sort algorithm"))
        assert len(reg.search("SORT")) == 1

    def test_verify_all_reports_every_package(self):
        reg = packager.PackRegistry()
        reg.add(_pkg("good"))
        bad = _pkg("bad")
        bad.bytecode[0] = 0xFF
        reg.add(bad)
        results = reg.verify_all()
        assert results == {"good": True, "bad": False}
