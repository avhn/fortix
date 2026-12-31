"""Render the release inventory without including paths or tool-generated metadata."""

from collections import defaultdict
from io import BytesIO
import json
import os
from pathlib import Path
import re
import sys
from xml.etree import ElementTree
from zipfile import ZipFile


# These npm siblings omit LICENSE. Their manifests point to the same React Native
# monorepo and the installed react-native package supplies its root LICENSE.
RN_PACKAGES = {
    "@react-native/asset-utils",
    "@react-native/js-polyfills",
    "@react-native/normalize-colors",
    "@react-native/virtualized-lists",
}

# These Maven releases have license metadata but do not ship the license in the
# archive. Keep fallbacks keyed by release (and by the POM license) for review.
# The Hermes parser npm LICENSE and the Fresco v3.7.0 source LICENSE (Go proxy)
# match React Native's MIT text byte for byte. Infer's published source headers
# and its v0.17.0 root LICENSE match the Yoga v1.19.0 LICENSE (Go proxy).
# Expo's MIT POMs name the Expo repositories or point to the shared Expo license.
MAVEN_LICENSES = {
    "com.facebook.hermes:hermes-android:260318099.0.5": "react-native",
    "com.facebook.react:react-android:0.88.2": "react-native",
    "com.facebook.infer.annotation:infer-annotation:0.18.0": "facebook",
    "com.facebook.yoga:proguard-annotations:1.19.0": "facebook",
    "io.github.expo.kolibri:kolibri-android:0.3.0": "expo",
    "io.github.expo.kolibri:runtime:0.3.0": "expo",
    "io.github.expo.pika:pika-api:1.1.0": "expo",
    "io.github.expo:expo-modules-v2-react:0.3.0": "expo",
}
APACHE_NAMES = {
    "apache 2.0", "apache-2", "apache-2.0", "apache license, version 2.0",
    "the apache license, version 2.0", "the apache software license, version 2.0",
}
LEGAL_FILE = re.compile(r"(?:licen[cs]e|licen[cs]e-third-party|licen[cs]e-notice|notice|patents|copying)(?:\.(?:txt|md))?", re.I)
APACHE_END = "   END OF TERMS AND CONDITIONS"
NATIVE_LICENSE_DIR = Path(__file__).with_name("mobile-licenses")
UPSTREAM = "https://raw.githubusercontent.com/"
HERMES_RELEASE = "facebook/hermes/hermes-v260318099.0.5"
HERMES_INTERNAL_JS = UPSTREAM + HERMES_RELEASE + "/lib/InternalJavaScript/"
NDK_LLVM = "https://android.googlesource.com/toolchain/llvm-project/+/d8003a456d14a3deb8054cdaa529ffbf02d9b262/"
NDK_CXX = "ndk-cxx"

# Source URLs identify the reviewed release or upstream license revision. When
# a project has no separate license file, keep its notice from the source.
NATIVE_LICENSES = {
    "jpeg-license": ("libjpeg-turbo 2.1.5.1 [license]", UPSTREAM + "libjpeg-turbo/libjpeg-turbo/2.1.5.1/LICENSE.md"),
    "jpeg-ijg": ("libjpeg-turbo 2.1.5.1 [IJG]", UPSTREAM + "libjpeg-turbo/libjpeg-turbo/2.1.5.1/README.ijg"),
    "webp-license": ("libwebp 1.3.2 [license]", UPSTREAM + "webmproject/libwebp/v1.3.2/COPYING"),
    "webp-patents": ("libwebp 1.3.2 [patents]", UPSTREAM + "webmproject/libwebp/v1.3.2/PATENTS"),
    "giflib": ("giflib 5.2.1", "https://sourceforge.net/p/giflib/code/ci/5.2.1/tree/COPYING?format=raw"),
    # square/okio-zstd parent-0.4.0 pins this pre-tag Zstandard 1.5.8 commit.
    "zstandard": ("Zstandard 1.5.8 (BSD option)", UPSTREAM + "facebook/zstd/1dbc2e09084e843f6c0dcc2d0791610015c50979/LICENSE"),
    "folly": ("Folly 2024.11.18.00", UPSTREAM + "facebook/folly/v2024.11.18.00/LICENSE"),
    "glog": ("glog 0.3.5", UPSTREAM + "google/glog/v0.3.5/COPYING"),
    "double-conversion": ("double-conversion 1.1.6", UPSTREAM + "google/double-conversion/v1.1.6/LICENSE"),
    "fast-float-8.0.0": ("fast_float 8.0.0 (MIT option)", UPSTREAM + "fastfloat/fast_float/v8.0.0/LICENSE-MIT"),
    "fmt": ("fmt 12.1.0", UPSTREAM + "fmtlib/fmt/12.1.0/LICENSE"),
    "boost-1.83.0": ("Boost 1.83.0", UPSTREAM + "boostorg/boost/boost-1.83.0/LICENSE_1_0.txt"),
    "boost-1.86.0": ("Boost.Context 1.86.0", UPSTREAM + HERMES_RELEASE + "/external/boost/boost_1_86_0/LICENSE_1_0.txt"),
    "dtoa": ("David M. Gay dtoa (2016-01-18 snapshot)", UPSTREAM + HERMES_RELEASE + "/external/dtoa/dtoa.c"),
    "dtoa-g-fmt": ("David M. Gay g_fmt (2016-01-18 snapshot)", UPSTREAM + HERMES_RELEASE + "/external/dtoa/g_fmt.c"),
    "dragonbox": ("Dragonbox beeeef91 (Boost option)", UPSTREAM + "jk-jeon/dragonbox/beeeef91cf6fef89a4d4ba5e95d47ca64ccb3a44/LICENSE-Boost"),
    "fast-float-8.1.0": ("fast_float 8.1.0 (MIT option)", UPSTREAM + "fastfloat/fast_float/88b1e5321c6918cbe091afd76728296290668403/LICENSE-MIT"),
    "hermes-llvh": ("LLVM/LLVH (Hermes snapshot)", UPSTREAM + HERMES_RELEASE + "/external/llvh/LICENSE.txt"),
    "hermes-llvh-support": ("LLVM System Interface Library (Hermes snapshot)", UPSTREAM + HERMES_RELEASE + "/external/llvh/include/llvh/Support/LICENSE.TXT"),
    "hermes-llvh-md5": ("LLVM MD5 (Hermes snapshot)", UPSTREAM + HERMES_RELEASE + "/external/llvh/lib/Support/MD5.cpp"),
    "hermes-llvh-sha1": ("LLVM SHA1 (Hermes snapshot) [source attribution]", UPSTREAM + HERMES_RELEASE + "/external/llvh/lib/Support/SHA1.cpp"),
    "hermes-llvh-unicode": ("LLVM ConvertUTF (Hermes snapshot)", UPSTREAM + HERMES_RELEASE + "/external/llvh/lib/Support/ConvertUTF.cpp"),
    "hermes-regex": ("libc++ regex (Hermes snapshot)", UPSTREAM + HERMES_RELEASE + "/include/hermes/Regex/LICENSE.TXT"),
    "hermes-promise": ("then/promise 8.3.0", UPSTREAM + "then/promise/9d5851d7adefde580589a041ebfcbd030d39f6fd/LICENSE"),
    "hermes-async-await": ("TC39 async/await proposal (spawn adaptation)", UPSTREAM + "tc39/proposal-async-await/7e2b39fbd3f390d0ae659a2dafcdaa5633ab32ac/LICENSE"),
    "hermes-babel": ("Babel async generator helpers", UPSTREAM + "babel/babel/dcfa42b933299644c4e78168cb4678ecbfae67ed/LICENSE"),
    "hermes-iterator-helpers": ("ECMAScript Shims iterator helpers 1.2.2", HERMES_INTERNAL_JS + "05-IteratorHelperDependencies.js"),
    "hermes-iterator-dependencies": ("Iterator helper dependencies (Hermes snapshot)", HERMES_INTERNAL_JS + "05-IteratorHelperDependencies.js"),
    "hermes-lodash": ("Lodash 4.17.15", UPSTREAM + "lodash/lodash/4.17.15/LICENSE"),
    "hermes-math-sum": ("Math.sumPrecise polyfill (Kevin Gibbons)", HERMES_INTERNAL_JS + "20-MathPrototypeSumPrecise.js"),
    "hermes-python-fsum": ("CPython math.fsum (Math.sumPrecise adaptation)", UPSTREAM + "python/cpython/48dfd74a9db9d4aa9c6f23b4a67b461e5d977173/LICENSE"),
    "hermes-folly-base64": ("Folly Base64 (Hermes adaptation)", UPSTREAM + "facebook/folly/v2024.01.15.00/LICENSE"),
    "hermes-whatwg-encoding": ("WHATWG Encoding single-byte tables (TextDecoder)", UPSTREAM + "whatwg/encoding/2c3853e461afd718be198772170d024e427aee21/LICENSE"),
    "unicode-17.0.0": ("Unicode Character Database 17.0.0 [copyright]", "https://www.unicode.org/Public/17.0.0/ucd/ReadMe.txt"),
    "unicode-license": ("Unicode Character Database 17.0.0 [license]", "https://www.unicode.org/license.txt"),
    "zip": ("zip f72dce22", UPSTREAM + HERMES_RELEASE + "/external/zip/UNLICENSE"),
    "miniz": ("miniz 1.15 r4", UPSTREAM + HERMES_RELEASE + "/external/zip/src/miniz.h"),
    "cpufeatures": ("Android NDK r27b cpufeatures [notice]", "https://android.googlesource.com/platform/ndk/+/refs/tags/ndk-r27b/sources/android/cpufeatures/NOTICE"),
    "ndk-libunwind": ("Android NDK libunwind", NDK_LLVM + "libunwind/LICENSE.TXT"),
    "ndk-compiler-rt": ("Android NDK compiler-rt builtins", NDK_LLVM + "compiler-rt/LICENSE.TXT"),
    "ndk-ryu": ("Ryu in Android NDK libc++", NDK_LLVM + "libcxx/src/ryu/d2s.cpp"),
    "kolibri": ("Kolibri 0.3.0", UPSTREAM + "expo/kolibri/v0.3.0/LICENSE.txt"),
}

# Keys are the resolved Maven release and the AAR library name. Every ABI is
# checked; an empty tuple means the Maven wrapper license covers the library.
# NDK_CXX covers the shared runtime or a statically linked copy of its code.
# React Android's libjsi.so defines Folly, glog, double-conversion and
# fast_float symbols. libreactnative.so also contains Boost and fmt build paths.
# Hermes links InternalJavaScript and the core and contrib extensions into the
# VM. The extension scripts use Hermes's MIT license; TextDecoder adds tables.
# The shipped Hermes and JSI ELFs also contain NDK libunwind and builtins.
NATIVE_MAVEN = {
    "com.facebook.fbjni:fbjni:0.7.0": {"libc++_shared.so": (NDK_CXX, "ndk-libunwind", "ndk-ryu"), "libfbjni.so": ()},
    "com.facebook.fresco:animated-gif:3.7.0": {"libgifimage.so": ("giflib", NDK_CXX, "ndk-libunwind")},
    "com.facebook.fresco:imagepipeline-native:3.7.0": {"libimagepipeline.so": ()},
    "com.facebook.fresco:nativeimagefilters:3.7.0": {"libnative-filters.so": (NDK_CXX, "ndk-libunwind")},
    "com.facebook.fresco:nativeimagetranscoder:3.7.0": {
        "libnative-imagetranscoder.so": ("jpeg-license", "jpeg-ijg", NDK_CXX, "ndk-libunwind"),
    },
    # Fresco unpacks libpng and libjpeg-turbo here, but the linker only adds WebP.
    "com.facebook.fresco:webpsupport:3.7.0": {
        "libstatic-webp.so": ("webp-license", "webp-patents", "cpufeatures", NDK_CXX, "ndk-libunwind"),
    },
    "com.facebook.hermes:hermes-android:260318099.0.5": {
        "libhermesvm.so": (
            "boost-1.86.0", "dtoa", "dtoa-g-fmt", "dragonbox", "fast-float-8.1.0", "hermes-llvh",
            "hermes-llvh-support", "hermes-llvh-md5", "hermes-llvh-sha1", "hermes-llvh-unicode", "hermes-regex",
            "unicode-17.0.0", "unicode-license", "zip", "miniz", "ndk-libunwind", "ndk-compiler-rt", "hermes-folly-base64",
            "hermes-whatwg-encoding", "hermes-promise", "hermes-async-await", "hermes-babel", "hermes-iterator-helpers",
            "hermes-iterator-dependencies", "hermes-lodash", "hermes-math-sum", "hermes-python-fsum",
        ),
    },
    "com.facebook.react:react-android:0.88.2": {
        "libc++_shared.so": (NDK_CXX, "ndk-libunwind", "ndk-ryu"),
        "libfbjni.so": (),  # Same AAR payload as fbjni 0.7.0; see its Apache notice.
        "libhermestooling.so": (),
        "libjsi.so": ("folly", "glog", "double-conversion", "fast-float-8.0.0", "ndk-libunwind", "ndk-compiler-rt"),
        "libreactnative.so": ("folly", "glog", "double-conversion", "fast-float-8.0.0", "fmt", "boost-1.83.0"),
    },
    "com.squareup.zstd:zstd-kmp-android:0.4.0": {"libzstd-kmp.so": ("zstandard", NDK_CXX, "ndk-libunwind")},
    # Expo statically links this Prefab archive into libexpo-modules-v2.so.
    "io.github.expo.kolibri:kolibri-android:0.3.0": {"libkolibri.a": ("kolibri",)},
}
AAR_NATIVE = re.compile(r"(?:jni/([^/]+)/(.*\.so)|prefab/modules/[^/]+/libs/android\.[^/]+/([^/]+\.a))")

# These outputs are built by the projects in the release instead of coming from
# Maven AARs. Their npm/Go notices are collected separately.
NATIVE_LOCAL = {
    "libappmodules.so": "react-native@0.88.2",
    "libexpo-modules-core.so": "expo-modules-core@58.2.4",
    "libexpo-modules-jsi.so": "expo-modules-core@58.2.4",
    "libexpo-modules-v2.so": "expo-modules-core@58.2.4",
    "libreact_codegen_safeareacontext.so": "react-native-safe-area-context@5.11.1",
}


def text(path):
    return path.read_text(encoding="utf-8-sig")


def legal_files(directory):
    return {path.name: text(path) for path in sorted(directory.iterdir())
            if path.is_file() and LEGAL_FILE.fullmatch(path.name)}


def is_license(name):
    return name.lower().split(".", 1)[0] in {"license", "licence", "copying"}


def map_sources(sourcemap):
    if "sections" in sourcemap:
        for section in sourcemap["sections"]:
            yield from map_sources(section["map"])
    else:
        if sourcemap.get("sourceRoot") not in (None, "", "/"):
            raise ValueError("Unexpected Metro sourceRoot; cannot attribute sources")
        yield from sourcemap["sources"]


def metro_packages(sourcemap, mobile):
    packages = set()
    for source in map_sources(sourcemap):
        # Metro and Expo inject these preludes/shims with no independent package.
        if source == "__prelude__" or source.startswith(("\0polyfill:", "\0shim:")):
            continue
        # Expo's server-relative Metro paths start at the app root, not at /.
        path = mobile / source.lstrip("/")
        if not path.is_file() and Path(source).is_absolute() and Path(source).is_file():
            path = Path(source)
        relative = path.relative_to(mobile)
        parts = relative.parts
        if ".." in parts:
            raise ValueError(f"Unexpected Metro source outside app: {source}")
        if "node_modules" not in parts and path.is_file():
            continue  # Fortix application code.
        if "node_modules" not in parts:
            raise ValueError(f"Unattributed Metro source: {source}")
        start = max(i for i, part in enumerate(parts) if part == "node_modules") + 1
        end = start + (2 if parts[start].startswith("@") else 1)
        packages.add(mobile.joinpath(*parts[:end]))
    if not packages:
        raise ValueError("The release Metro source map contains no npm packages")
    return packages


def pom_licenses(coordinate, poms, seen=()):
    if coordinate in seen or coordinate not in poms:
        raise ValueError(f"Missing Maven license metadata for {coordinate}")
    pom = text(Path(poms[coordinate]))
    if "<!DOCTYPE" in pom:
        raise ValueError(f"Unexpected DOCTYPE in Maven POM for {coordinate}")
    root = ElementTree.fromstring(pom)
    licenses = root.findall("{*}licenses/{*}license")
    if licenses:
        properties = {node.tag.split("}")[-1]: node.text for node in root.findall("{*}properties/*")
                      if node.text is not None}

        def field(license_node, name):
            value = license_node.findtext("{*}" + name, "").strip()
            value = re.sub(r"\$\{([^}]+)\}", lambda m: properties.get(m[1], m[0]), value)
            if not value or "${" in value:
                raise ValueError(f"Missing Maven license {name} for {coordinate}")
            return value

        return [(field(license_node, "name"), field(license_node, "url")) for license_node in licenses]
    parent = root.find("{*}parent")
    if parent is None:
        raise ValueError(f"Missing Maven license for {coordinate}")
    key = ":".join(parent.findtext("{*}" + field, "").strip() for field in ("groupId", "artifactId", "version"))
    return pom_licenses(key, poms, (*seen, coordinate))


def archive_legal_files(path):
    with ZipFile(path) as archive:
        for entry in archive.namelist():
            name = entry.rsplit("/", 1)[-1]
            if LEGAL_FILE.fullmatch(name):
                yield name, archive.read(entry).decode("utf-8-sig")
            elif path.suffix == ".aar" and (entry == "classes.jar" or entry.startswith("libs/") and entry.endswith(".jar")):
                with ZipFile(BytesIO(archive.read(entry))) as jar:
                    for sub in jar.namelist():
                        name = sub.rsplit("/", 1)[-1]
                        if LEGAL_FILE.fullmatch(name):
                            yield name, jar.read(sub).decode("utf-8-sig")


class Notices:
    def __init__(self):
        self.groups = defaultdict(set)

    def add(self, component, license_text):
        # Group identical texts despite CRLF or differing final newline counts.
        license_text = license_text.replace("\r\n", "\n").rstrip("\n")
        if not license_text.strip():
            raise ValueError(f"Empty license or notice for {component}")
        self.groups[license_text].add(component)

    def render(self):
        print("Third-party notices for Fortix Android\n")
        print("Release inventory: linked Android arm64 Go modules, Metro's Android release")
        print("bundle, Android release runtime classpath, and embedded native code.\n")
        for index, (license_text, components) in enumerate(
                sorted(self.groups.items(), key=lambda entry: (sorted(entry[1]), entry[0])), 1):
            print(f"===== License or notice {index} =====\n")
            print(*sorted(components), sep="\n", end="\n\n")
            print(license_text, end="\n\n")


def add_go(notices, goroot, modules):
    runtime_license = goroot / "LICENSE"
    if not runtime_license.is_file():
        runtime_license = goroot.parent / "LICENSE"
    runtime = "Go: Go runtime and standard library (BSD-3-Clause)"
    notices.add(runtime, text(runtime_license))
    if (goroot / "PATENTS").is_file():
        notices.add(runtime + " [PATENTS]", text(goroot / "PATENTS"))
    for line in text(modules).splitlines():
        module, version, directory = line.split("\t")
        component = f"Go: {module} {version}"
        if not version or not directory or not (Path(directory) / "LICENSE").is_file():
            raise ValueError(f"Missing Go version or license for {module}")
        for name in ("LICENSE", "NOTICE", "PATENTS"):
            path = Path(directory) / name
            if path.is_file():
                notices.add(component if name == "LICENSE" else f"{component} [{name}]", text(path))


def add_npm(notices, directory, mobile, origin):
    package = json.loads(text(directory / "package.json"))
    component = f"{origin}: {package['name']}@{package['version']}"
    files = legal_files(directory)
    if not any(is_license(name) for name in files):
        rn = mobile / "node_modules/react-native"
        manifest = json.loads(text(rn / "package.json"))
        if package["name"] not in RN_PACKAGES or package["version"] != manifest["version"] or package.get("license") != "MIT":
            raise ValueError(f"Missing npm license for {component}")
        files["LICENSE"] = text(rn / "LICENSE")
    for name, contents in files.items():
        notices.add(component if is_license(name) else f"{component} [{name}]", contents)
    return f"{package['name']}@{package['version']}"


def add_native_maven(notices, artifacts, ndk_version, apache):
    shared = set()
    cxx_providers = set()
    emitted = set()
    for coordinate, paths in sorted(artifacts.items()):
        reviewed = NATIVE_MAVEN.get(coordinate, {})
        for path in map(Path, paths):
            if path.suffix != ".aar":
                continue
            with ZipFile(path) as archive:
                for entry in sorted(archive.namelist()):
                    match = AAR_NATIVE.fullmatch(entry)
                    if not match:
                        continue
                    abi, shared_name, static_name = match.groups()
                    name = shared_name or static_name
                    if name not in reviewed:
                        raise ValueError(f"Unreviewed Android native library: {coordinate} {entry}; "
                                         "review the exact release and update NATIVE_MAVEN")
                    if abi:
                        shared.add(f"{abi}/{name}")
                    if (coordinate, name) in emitted:
                        continue
                    for key in reviewed[name]:
                        if key == NDK_CXX:
                            cxx_providers.add((coordinate, name))
                            continue
                        component, source = NATIVE_LICENSES[key]
                        label = f"Android native: {component} (in {coordinate}, {name})"
                        notices.add(f"{label} <{source}>", text(NATIVE_LICENSE_DIR / (key + ".txt")))
                        if key == "cpufeatures":
                            notices.add(label + " [Apache-2.0]", apache)
                        elif key == "jpeg-ijg":
                            notices.add(label, "This software is based in part on the work of the Independent JPEG Group.")
                    emitted.add((coordinate, name))
    if cxx_providers:
        add_cxx_runtime(notices, sorted(cxx_providers), ndk_version, apache)
    return shared


def check_merged_native(merged, maven, npm_projects):
    for entry in sorted(set(merged) - maven):
        name = entry.rsplit("/", 1)[-1]
        if name == "libgojni.so":
            continue  # Fortix core; add_go accounts for the linked Go modules.
        if NATIVE_LOCAL.get(name) not in npm_projects:
            raise ValueError(f"Unreviewed merged Android native library: {entry}; "
                             "review its provider and version in NATIVE_LOCAL")


def add_cxx_runtime(notices, providers, ndk_version, apache):
    # Read the LLVM and legacy terms from the build's installed NDK. FBJNI's
    # prebuilt runtime and Zstandard's static copy can come from other r27 builds.
    toolchain = Path(os.environ["ANDROID_HOME"]) / "ndk" / ndk_version / "NOTICE.toolchain"
    sections = re.split(r"^={20,}$", text(toolchain), flags=re.MULTILINE)
    llvm = next((part.split("---- LLVM Exceptions to the Apache 2.0 License ----", 1)[1].strip()
                 for part in sections if "---- LLVM Exceptions to the Apache 2.0 License ----" in part), None)
    for library in ("libc++", "libc++abi", "compiler-rt"):
        section_name = library.replace("-", "_")
        index = next((i for i, part in enumerate(sections)
                      if f"The {section_name} library is dual licensed" in part), None)
        if not llvm or index is None or index + 2 >= len(sections) or "University of Illinois/NCSA" not in sections[index + 1]:
            raise ValueError(f"Missing {library} license in Android NDK {ndk_version} NOTICE.toolchain")
        for coordinate, name in providers:
            label = f"Android native: {library} (in {coordinate}, {name}; NDK {ndk_version} terms)"
            notices.add(label + " [Apache-2.0]", apache)
            notices.add(label + " [LLVM exceptions]", llvm)
            for part in sections[index:index + 3]:
                notices.add(label + " [legacy license]", part.strip("\n"))


def add_android(notices, android, mobile):
    gradle_license = text(Path(android["gradleLicense"]))
    apache, marker, _ = gradle_license.partition(APACHE_END)
    if "Version 2.0, January 2004" not in apache or not marker:
        raise ValueError("Gradle distribution does not contain the Apache 2.0 text")
    apache += marker
    maven_native = add_native_maven(notices, android["modules"], android["ndkVersion"], apache)
    npm = mobile / "node_modules"
    npm_projects = set()
    for project in android["local"]:
        directory = Path(project["directory"])
        if project["path"] in {":fortix-tunnel", ":fortix-tunnel$core"} and directory.is_relative_to(mobile / "modules/fortix-tunnel"):
            continue  # Fortix's own Android module and Go AAR.
        if not directory.is_relative_to(npm):
            raise ValueError(f"Unattributed Android project: {project['path']}")
        while not (directory / "package.json").is_file():
            directory = directory.parent
            if directory == npm:
                raise ValueError(f"Missing npm package for Android project {project['path']}")
        npm_projects.add(add_npm(notices, directory, mobile, "Android project"))
    merged = android["mergedNative"]
    if not merged:
        raise ValueError("No merged Android release native libraries found")
    if any(entry.endswith("/libappmodules.so") for entry in merged):
        npm_projects.add(add_npm(notices, npm / "react-native", mobile, "Android project"))
    check_merged_native(merged, maven_native, npm_projects)
    for coordinate, paths in sorted(android["modules"].items()):
        licenses = pom_licenses(coordinate, android["poms"])
        metadata = "; ".join(f"{name} <{url}>" for name, url in sorted(licenses))
        artifact = f"Android Maven: {coordinate}"
        files = set(entry for path in paths for entry in archive_legal_files(Path(path)))
        names = {name.lower() for name, _ in licenses}
        primary = None
        if names <= APACHE_NAMES:
            primary = apache
            # Apache archives can append component-specific attributions to the
            # common terms and their standard appendix. Keep those separately.
            trimmed = set()
            for name, contents in files:
                if is_license(name) and APACHE_END in contents:
                    contents = contents.split(APACHE_END, 1)[1]
                    if contents.strip().startswith("APPENDIX: How to apply the Apache License"):
                        contents = contents.split("limitations under the License.", 1)[-1]
                    contents = contents.strip("\n")
                if contents.strip():
                    trimmed.add((name, contents))
            files = trimmed
        elif len(licenses) == 1 and names <= {"mit", "mit license", "the mit license"}:
            group, module, version = coordinate.split(":")
            source = MAVEN_LICENSES.get(coordinate)
            if group == "com.facebook.fresco" and version == "3.7.0":
                source = "react-native"
            if (group, module) in EXPO_PREBUILT and (npm / EXPO_PREBUILT[group, module] / "package.json").is_file():
                package = npm / EXPO_PREBUILT[group, module]
                if json.loads(text(package / "package.json"))["version"] == version:
                    primary = text(package / "LICENSE")
            if source == "facebook":
                primary = text(npm / "react-native/LICENSE").replace(
                    "Copyright (c) Meta Platforms, Inc. and affiliates.",
                    "Copyright (c) Facebook, Inc. and its affiliates.")
            elif source:
                primary = text(npm / source / "LICENSE")
            elif coordinate == "org.brotli:dec:0.1.2":
                primary = BROTLI_LICENSE
                files.add(("Source attribution", "Copyright 2015 Google Inc. All Rights Reserved."))
            if source == "expo":
                metadata += "; MIT text from the Expo npm distribution"
        elif coordinate == "com.parse.bolts:bolts-tasks:1.4.0" and names == {"bsd license"}:
            primary = BOLTS_LICENSE
            files.add(("PATENTS from Bolts v1.1.0", BOLTS_PATENTS))
            metadata += "; BSD text from Bolts v1.1.0, with 1.4.0 source attribution"
        if primary:
            notices.add(f"{artifact} ({metadata})", primary)
        elif not any(is_license(name) for name, _ in files):
            raise ValueError(f"Missing Maven license text for {coordinate} ({metadata})")
        for name, contents in sorted(files):
            notices.add(f"{artifact} [{name}] ({metadata})", contents)


# These POMs come from the matching prebuilt AARs in the Expo npm packages.
EXPO_PREBUILT = {
    ("expo.modules.asset", "expo.modules.asset"): "expo-asset",
    **{("host.exp.exponent", "expo.modules." + artifact): "expo-" + package for artifact, package in (
        ("documentpicker", "document-picker"), ("filesystem", "file-system"), ("font", "font"),
        ("keepawake", "keep-awake"), ("statusbar", "status-bar"), ("systemui", "system-ui"),
    )},
}


def main(mobile, goroot, staging):
    notices = Notices()
    add_go(notices, goroot, staging / "go-modules")
    android = json.loads(text(staging / "android.json"))
    sourcemap = json.loads(text(Path(android["sourceMap"])))
    for package in sorted(metro_packages(sourcemap, mobile)):
        add_npm(notices, package, mobile, "JavaScript")
    # Prebuild copies the font files into the app; Metro never sees this package.
    font = mobile / "node_modules/@expo-google-fonts/inter"
    version = json.loads(text(font / "package.json"))["version"]
    notices.add(f"Font: Inter (@expo-google-fonts/inter@{version})", text(font / "LICENSE_FONT"))
    add_android(notices, android, mobile)
    notices.render()


# The Brotli source distribution (Go proxy, v0.6.0) supplies the license named
# in the Java decoder parent POM.
BROTLI_LICENSE = """Copyright (c) 2009, 2010, 2013-2016 by the Brotli Authors.

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in
all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.  IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
THE SOFTWARE."""

# The Bolts 1.4.0 POM links a moving branch that has since switched to MIT.
# The 1.4.0 sources cite the BSD license and patent grant. The last BSD-era
# tagged source available in the Go registry (v1.1.0) provides the texts below;
# the copyright attribution from the 1.4.0 Maven sources is also included.
BOLTS_LICENSE = """Bolts 1.4.0 source attribution: Copyright (c) 2014, Facebook, Inc.

BSD License

For Bolts software

Copyright (c) 2013, Facebook, Inc.
All rights reserved.

Redistribution and use in source and binary forms, with or without modification, are permitted provided that the following conditions are met:

* Redistributions of source code must retain the above copyright notice, this list of conditions and the following
  disclaimer.
  
* Redistributions in binary form must reproduce the above copyright notice, this list of conditions and the following
  disclaimer in the documentation and/or other materials provided with the distribution.
  
THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES,
INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY,
WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF
THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE."""

BOLTS_PATENTS = """Additional Grant of Patent Rights

“Software” means the Bolts software distributed by Facebook, Inc.

Facebook hereby grants you a perpetual, worldwide, royalty-free, non-exclusive, irrevocable (subject to the termination
provision below) license under any rights in any patent claims owned by Facebook, to make, have made, use, sell, offer
to sell, import, and otherwise transfer the Software. For avoidance of doubt, no license is granted under Facebook’s
rights in any patent claims that are infringed by (i) modifications to the Software made by you or a third party, or
(ii) the Software in combination with any software or other technology provided by you or a third party.
 
The license granted hereunder will terminate, automatically and without notice, for anyone that makes any claim
(including by filing any lawsuit, assertion or other action) alleging (a) direct, indirect, or contributory infringement
or inducement to infringe any patent: (i) by Facebook or any of its subsidiaries or affiliates, whether or not such
claim is related to the Software, (ii) by any party if such claim arises in whole or in part from any software, product
or service of Facebook or any of its subsidiaries or affiliates, whether or not such claim is related to the Software,
or (iii) by any party relating to the Software; or (b) that any right in any patent claim of Facebook is invalid or
unenforceable."""

if __name__ == "__main__":
    try:
        main(*(Path(arg) for arg in sys.argv[1:]))
    except (OSError, ValueError, KeyError, ElementTree.ParseError) as error:
        sys.exit(f"mobile notices: {error}")
