const std = @import("std");
const bp = @import("bedplate_crypto");

test "ML-KEM round trip and explicit lifetime" {
    var keys = try bp.KemKeyPair.generate();
    defer keys.deinit();
    const public = try keys.publicKey();
    var a: bp.SharedSecret = .{};
    defer a.deinit();
    const ciphertext = try bp.encapsulate(&public, &a);
    var b: bp.SharedSecret = .{};
    defer b.deinit();
    try keys.decapsulate(&ciphertext, &b);
    try std.testing.expectEqualSlices(u8, &a.bytes, &b.bytes);
    keys.deinit();
    try std.testing.expectError(error.ClosedKey, keys.publicKey());
}

test "ML-DSA verification checks the message" {
    var keys = try bp.SigningKeyPair.generate();
    defer keys.deinit();
    const public = try keys.publicKey();
    const signature = try keys.sign("Bedplate Crypto");
    try bp.verify(&public, "Bedplate Crypto", &signature);
    try std.testing.expectError(error.Authentication, bp.verify(&public, "modified", &signature));
}

test "Rust CLI signatures interoperate with Zig" {
    const allocator = std.testing.allocator;
    const cli = std.process.getEnvVarOwned(allocator, "BPCRYPTO_BIN") catch |err| switch (err) {
        error.EnvironmentVariableNotFound => return error.SkipZigTest,
        else => return err,
    };
    defer allocator.free(cli);
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const path = try temp.dir.realpathAlloc(allocator, ".");
    defer allocator.free(path);
    const message = "Rust and Zig signatures";
    try temp.dir.writeFile(.{ .sub_path = "message", .data = message });

    var key = try bp.SigningKeyPair.generate();
    defer key.deinit();
    const pubkey = try key.publicKey();
    const signature = try key.sign(message);
    try temp.dir.writeFile(.{ .sub_path = "zig.raw", .data = &pubkey });
    try temp.dir.writeFile(.{ .sub_path = "zig.sig", .data = &signature });
    try runCli(path, &.{ cli, "verify", "message", "--key", "zig.raw", "--signature", "zig.sig" });
    try runCli(path, &.{ cli, "key", "generate", "--algorithm", "ml-dsa-65", "--public-out", "rust.raw", "--secret-out", "rust.der" });
    try runCli(path, &.{ cli, "sign", "message", "--key", "rust.der", "--output", "rust.sig" });

    const rust_key = try temp.dir.readFileAlloc(allocator, "rust.raw", @sizeOf(bp.SigningPublicKey));
    defer allocator.free(rust_key);
    const rust_sig = try temp.dir.readFileAlloc(allocator, "rust.sig", @sizeOf(bp.Signature));
    defer allocator.free(rust_sig);
    try std.testing.expectEqual(@sizeOf(bp.SigningPublicKey), rust_key.len);
    try std.testing.expectEqual(@sizeOf(bp.Signature), rust_sig.len);
    try bp.verify(rust_key[0..@sizeOf(bp.SigningPublicKey)], message, rust_sig[0..@sizeOf(bp.Signature)]);
}

fn runCli(path: []const u8, argv: []const []const u8) !void {
    const allocator = std.testing.allocator;
    const result = try std.process.Child.run(.{ .allocator = allocator, .argv = argv, .cwd = path });
    defer allocator.free(result.stdout);
    defer allocator.free(result.stderr);
    try std.testing.expectEqual(std.process.Child.Term{ .Exited = 0 }, result.term);
}
