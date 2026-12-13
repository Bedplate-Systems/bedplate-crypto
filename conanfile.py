from conan import ConanFile
from conan.errors import ConanInvalidConfiguration
from conan.tools.cmake import CMake, CMakeToolchain, cmake_layout
from conan.tools.files import copy


class BedplateCryptoRecipe(ConanFile):
    name = "bedplate-crypto"
    version = "0.1.0"
    license = ("MIT", "Apache-2.0")
    url = "https://github.com/Bedplate-Systems/bedplate-crypto"
    description = "Classical and post-quantum cryptography with a native C and C++ SDK"
    package_type = "library"
    settings = "os", "arch", "compiler", "build_type"
    options = {"shared": [True, False]}
    default_options = {"shared": True}
    exports_sources = (
        "Cargo.toml", "Cargo.lock", "CMakeLists.txt", "LICENSE-*", "cmake/*",
        "benchmarks/*", "crates/*", "cli/*", "bindings/c/include/*",
        "bindings/cpp/include/*", "bindings/python/Cargo.toml",
        "bindings/python/src/*", "bindings/typescript/Cargo.toml",
        "bindings/typescript/src/*", "bindings/wasm/Cargo.toml", "bindings/wasm/src/*",
    )

    def layout(self):
        cmake_layout(self)

    def validate(self):
        if self.settings.os == "Windows" and (
            self.settings.compiler != "msvc" or self.settings.compiler.runtime != "dynamic"
        ):
            raise ConanInvalidConfiguration("Windows requires MSVC and the dynamic C runtime")
        if self.settings.os != self.settings_build.os or self.settings.arch != self.settings_build.arch:
            raise ConanInvalidConfiguration("Use matching build and host profiles")
        if self.settings.build_type != "Release":
            raise ConanInvalidConfiguration("Use a Release profile")

    def generate(self):
        toolchain = CMakeToolchain(self)
        toolchain.variables["BUILD_TESTING"] = False
        toolchain.variables["BP_INSTALL_SHARED"] = bool(self.options.shared)
        toolchain.variables["BP_INSTALL_STATIC"] = not bool(self.options.shared)
        toolchain.generate()

    def build(self):
        cmake = CMake(self)
        cmake.configure()
        cmake.build()

    def package(self):
        CMake(self).install()
        copy(self, "LICENSE-*", self.source_folder, f"{self.package_folder}/licenses")

    def package_info(self):
        self.cpp_info.set_property("cmake_file_name", "BedplateCrypto")
        self.cpp_info.set_property("cmake_find_mode", "none")
        self.cpp_info.builddirs = ["lib/cmake/BedplateCrypto"]
