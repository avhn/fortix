"""Focused tests for the release inventory renderer. Run with python3 -I."""

from contextlib import redirect_stdout
import importlib.util
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from zipfile import ZipFile

spec = importlib.util.spec_from_file_location("mobile_notices", Path(__file__).with_name("mobile-notices.py"))
if spec is None or spec.loader is None:
    raise RuntimeError("Cannot load the mobile notices renderer")
notices = importlib.util.module_from_spec(spec)
spec.loader.exec_module(notices)


def native_fixture(mobile, version="3.7.0", extra=()):
    coordinate = f"com.facebook.fresco:animated-gif:{version}"
    aar = mobile / "animated-gif.aar"
    entry = "jni/arm64-v8a/libgifimage.so"
    with ZipFile(aar, "w") as archive:
        archive.writestr("LICENSE", "Wrapper license")
        for path in (entry, *extra):
            archive.writestr(path, "fixture library")
    pom = mobile / "animated-gif.pom"
    pom.write_text("""<project><licenses><license><name>MIT</name>
        <url>https://corp.example.com/license</url></license></licenses></project>""")
    rn = mobile / "node_modules/react-native"
    rn.mkdir(parents=True)
    (rn / "LICENSE").write_text("React Native MIT text fixture")
    gradle_license = mobile / "gradle-license"
    gradle_license.write_text(f"Version 2.0, January 2004\n{notices.APACHE_END}\n")
    return {"modules": {coordinate: [aar]}, "poms": {coordinate: pom}, "gradleLicense": gradle_license,
            "ndkVersion": "unused", "local": [], "mergedNative": [entry.removeprefix("jni/")]}


class MobileNoticesTest(unittest.TestCase):
    def test_indexed_metro_map_uses_the_bundled_nested_package(self):
        with TemporaryDirectory() as directory:
            mobile = Path(directory)
            (mobile / "index.ts").touch()
            bundled = mobile / "node_modules/parent/node_modules/@scope/child"
            bundled.mkdir(parents=True)
            (mobile / "node_modules/unbundled").mkdir()
            source = "/node_modules/parent/node_modules/@scope/child/main.js"
            sections = {"sections": [{"map": {"sources": ["__prelude__", "/index.ts", source, source]}}]}
            self.assertEqual(notices.metro_packages(sections, mobile), {bundled})

    def test_maven_license_inheritance_and_missing_metadata(self):
        with TemporaryDirectory() as directory:
            child = Path(directory) / "child.pom"
            child.write_text("""<project><parent><groupId>g</groupId>
                <artifactId>parent</artifactId><version>1</version></parent></project>""")
            parent = Path(directory) / "parent.pom"
            parent.write_text("""<project xmlns="http://maven.apache.org/POM/4.0.0">
                <licenses><license><name>Apache 2.0</name><url>https://corp.example.com/license</url>
                </license></licenses></project>""")
            self.assertEqual(notices.pom_licenses("g:child:1", {"g:child:1": child, "g:parent:1": parent}),
                             [("Apache 2.0", "https://corp.example.com/license")])
            with self.assertRaisesRegex(ValueError, "Missing Maven license metadata for g:parent:1"):
                notices.pom_licenses("g:child:1", {"g:child:1": child})

    def test_unlicensed_npm_package_is_an_error(self):
        with TemporaryDirectory() as directory:
            mobile = Path(directory)
            npm = mobile / "node_modules"
            rn = npm / "react-native"
            rn.mkdir(parents=True)
            (rn / "package.json").write_text('{"name":"react-native","version":"1"}')
            package = npm / "example"
            package.mkdir()
            (package / "package.json").write_text('{"name":"example","version":"1","license":"MIT"}')
            with self.assertRaisesRegex(ValueError, "Missing npm license for JavaScript: example@1"):
                notices.add_npm(notices.Notices(), package, mobile, "JavaScript")

    def test_maven_native_has_embedded_and_wrapper_notices(self):
        with TemporaryDirectory() as directory:
            mobile = Path(directory)
            inventory = notices.Notices()
            with patch.object(notices, "add_cxx_runtime") as cxx:
                notices.add_android(inventory, native_fixture(mobile), mobile)
            self.assertEqual(cxx.call_args.args[1], [("com.facebook.fresco:animated-gif:3.7.0", "libgifimage.so")])
            stdout = StringIO()
            with redirect_stdout(stdout):
                inventory.render()
            rendered = stdout.getvalue()
            self.assertIn("Wrapper license", rendered)
            self.assertIn("giflib 5.2.1 (in com.facebook.fresco:animated-gif:3.7.0, libgifimage.so)", rendered)
            self.assertIn("The GIFLIB distribution is Copyright (c) 1997  Eric S. Raymond", rendered)

    def test_hermes_and_jsi_emit_embedded_notices(self):
        runtime = {
            "Android NDK libunwind": "The libunwind library is dual licensed",
            "Android NDK compiler-rt builtins": "The compiler_rt library is dual licensed",
        }
        cases = {
            ("com.facebook.hermes:hermes-android:260318099.0.5", "libhermesvm.so"): {
                "then/promise 8.3.0": "Copyright (c) 2014 Forbes Lindesay",
                "TC39 async/await proposal (spawn adaptation)": "Version 2.0, January 2004",
                "Babel async generator helpers": "Sebastian McKenzie and other contributors",
                "ECMAScript Shims iterator helpers 1.2.2": "Copyright (c) 2022 ECMAScript Shims",
                "Iterator helper dependencies (Hermes snapshot)": "Copyright (C) 2015 Jordan Harband",
                "Lodash 4.17.15": "Copyright OpenJS Foundation and other contributors",
                "Math.sumPrecise polyfill (Kevin Gibbons)": "Copyright (c) 2024 Kevin Gibbons",
                "CPython math.fsum (Math.sumPrecise adaptation)":
                    "Portions derived from Python - Copyright (c) 2001 Python Software Foundation; All Rights Reserved",
                "WHATWG Encoding single-byte tables (TextDecoder)": "BSD 3-Clause License",
                "Folly Base64 (Hermes adaptation)": "Copyright (c) Meta Platforms, Inc. and affiliates.",
                "LLVM SHA1 (Hermes snapshot) [source attribution]": "This code is taken from public domain",
            },
            ("com.facebook.react:react-android:0.88.2", "libjsi.so"): {
                "Folly 2024.11.18.00": "Version 2.0, January 2004",
                "glog 0.3.5": "Copyright (c) 2008, Google Inc.",
                "double-conversion 1.1.6": "the V8 project authors",
                "fast_float 8.0.0 (MIT option)": "Copyright (c) 2021 The fast_float authors",
            },
        }
        with TemporaryDirectory() as directory:
            for (coordinate, library), expected in cases.items():
                with self.subTest(library=library):
                    aar = Path(directory) / (library + ".aar")
                    with ZipFile(aar, "w") as archive:
                        archive.writestr(f"jni/arm64-v8a/{library}", "fixture library")
                    inventory = notices.Notices()
                    notices.add_native_maven(inventory, {coordinate: [aar]}, "unused", "")
                    emitted = {label.split(f" (in {coordinate}, {library})")[0]: contents
                               for contents, labels in inventory.groups.items() for label in labels}
                    for component, attribution in (runtime | expected).items():
                        self.assertIn(attribution, emitted[f"Android native: {component}"])
                    if library == "libhermesvm.so":
                        self.assertIn("PYTHON SOFTWARE FOUNDATION LICENSE VERSION 2",
                                      emitted["Android native: CPython math.fsum (Math.sumPrecise adaptation)"])

    def test_unreviewed_aar_library_is_an_error(self):
        with TemporaryDirectory() as directory:
            mobile = Path(directory)
            android = native_fixture(mobile, extra=["jni/x86_64/libunreviewed.so"])
            with self.assertRaisesRegex(ValueError, "com.facebook.fresco:animated-gif:3.7.0 jni/x86_64/libunreviewed"):
                notices.add_android(notices.Notices(), android, mobile)

    def test_new_version_of_reviewed_native_library_is_an_error(self):
        with TemporaryDirectory() as directory:
            mobile = Path(directory)
            android = native_fixture(mobile, version="3.7.1")
            with self.assertRaisesRegex(ValueError, r"com\.facebook\.fresco:animated-gif:3\.7\.1 jni/arm64-v8a/libgifimage"):
                notices.add_android(notices.Notices(), android, mobile)

    def test_merged_library_must_have_a_reviewed_provider(self):
        path = "x86_64/libexpo-modules-core.so"
        notices.check_merged_native([path], set(), {"expo-modules-core@58.2.4"})
        for entries, projects in [([path], {"expo-modules-core@58.2.5"}), (["arm64-v8a/libunreviewed.so"], set())]:
            with self.subTest(entries=entries), self.assertRaisesRegex(ValueError, "Unreviewed merged Android native library"):
                notices.check_merged_native(entries, set(), projects)

    def test_same_license_is_written_once_with_sorted_components(self):
        inventory = notices.Notices()
        inventory.add("JavaScript: z@1", "exact text\r\n")
        inventory.add("Go: a 1", "exact text\n")
        stdout = StringIO()
        with redirect_stdout(stdout):
            inventory.render()
        self.assertEqual(stdout.getvalue().count("exact text"), 1)
        self.assertIn("Go: a 1\nJavaScript: z@1\n\nexact text", stdout.getvalue())


if __name__ == "__main__":
    unittest.main()
