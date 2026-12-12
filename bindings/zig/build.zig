const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});
    const include_dir = b.option([]const u8, "native-include", "Bedplate C ABI include directory") orelse "../../install/include";
    const native_lib = b.option([]const u8, "native-library", "Path to the native Bedplate import or shared library") orelse
        switch (target.result.os.tag) {
            .windows => "../../install/lib/bedplate_crypto_ffi.dll.lib",
            .macos => "../../install/lib/libbedplate_crypto_ffi.dylib",
            else => "../../install/lib/libbedplate_crypto_ffi.so",
        };
    const module = b.addModule("bedplate_crypto", .{
        .root_source_file = b.path("src/crypto.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    module.addIncludePath(.{ .cwd_relative = include_dir });
    module.addObjectFile(.{ .cwd_relative = native_lib });

    const test_module = b.createModule(.{
        .root_source_file = b.path("tests/smoke.zig"),
        .target = target,
        .optimize = optimize,
    });
    test_module.addImport("bedplate_crypto", module);
    const tests = b.addTest(.{ .root_module = test_module });
    const run = b.addRunArtifact(tests);
    const step = b.step("test", "Run native SDK tests");
    step.dependOn(&run.step);
}
