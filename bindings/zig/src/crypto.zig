//! Bedplate Crypto native PQ operations. Keep one owner for each key and secret.
const c = @cImport(@cInclude("bedplate_crypto.h"));

pub const Error = error{
    InvalidArgument,
    InvalidKey,
    Authentication,
    Provider,
    NativePanic,
    UnsupportedAbi,
    ClosedKey,
};

fn status(code: c.BpStatus) Error!void {
    switch (code) {
        c.BP_OK => {},
        c.BP_INVALID_ARGUMENT => return error.InvalidArgument,
        c.BP_INVALID_KEY => return error.InvalidKey,
        c.BP_AUTHENTICATION => return error.Authentication,
        c.BP_PANIC => return error.NativePanic,
        else => return error.Provider,
    }
}

fn requireAbi() Error!void {
    if (c.bp_abi_version() != 1) return error.UnsupportedAbi;
}

pub const KemPublicKey = [c.BP_MLKEM768_PUBLIC_LEN]u8;
pub const Ciphertext = [c.BP_MLKEM768_CIPHERTEXT_LEN]u8;
pub const SigningPublicKey = [c.BP_MLDSA65_PUBLIC_LEN]u8;
pub const Signature = [c.BP_MLDSA65_SIGNATURE_LEN]u8;

/// Caller-owned wiping shared secret. Deinitialize after its final use.
pub const SharedSecret = struct {
    bytes: [c.BP_SHARED_SECRET_LEN]u8 = @splat(0),

    pub fn deinit(self: *SharedSecret) void {
        _ = c.bp_wipe(&self.bytes, self.bytes.len);
    }
};

/// A C ABI ML-KEM key handle. Close once and keep it at a single ownership site.
pub const KemKeyPair = struct {
    handle: ?*c.BpKemKeyPair,

    pub fn generate() Error!KemKeyPair {
        try requireAbi();
        var key: ?*c.BpKemKeyPair = null;
        try status(c.bp_mlkem768_keypair_generate(&key));
        return .{ .handle = key orelse return error.Provider };
    }

    pub fn deinit(self: *KemKeyPair) void {
        if (self.handle) |key| c.bp_mlkem768_keypair_free(key);
        self.handle = null;
    }

    pub fn publicKey(self: *const KemKeyPair) Error!KemPublicKey {
        const key = self.handle orelse return error.ClosedKey;
        var output: KemPublicKey = undefined;
        try status(c.bp_mlkem768_public_key(key, &output, output.len));
        return output;
    }

    /// Recovers a secret into a caller-owned buffer. Use protocol-level key confirmation.
    pub fn decapsulate(self: *const KemKeyPair, ciphertext: *const Ciphertext, output: *SharedSecret) Error!void {
        output.deinit();
        const key = self.handle orelse return error.ClosedKey;
        try status(c.bp_mlkem768_decapsulate(key, ciphertext, ciphertext.len, &output.bytes, output.bytes.len));
    }
};

/// Creates a fresh ciphertext and writes its shared secret into caller-owned storage.
pub fn encapsulate(public: *const KemPublicKey, output: *SharedSecret) Error!Ciphertext {
    output.deinit();
    try requireAbi();
    var ciphertext: Ciphertext = undefined;
    try status(c.bp_mlkem768_encapsulate(public, public.len, &ciphertext, ciphertext.len, &output.bytes, output.bytes.len));
    return ciphertext;
}

/// A C ABI ML-DSA signing key handle. Deinitialize after its final use.
pub const SigningKeyPair = struct {
    handle: ?*c.BpSignKeyPair,

    pub fn generate() Error!SigningKeyPair {
        try requireAbi();
        var key: ?*c.BpSignKeyPair = null;
        try status(c.bp_mldsa65_keypair_generate(&key));
        return .{ .handle = key orelse return error.Provider };
    }

    pub fn deinit(self: *SigningKeyPair) void {
        if (self.handle) |key| c.bp_mldsa65_keypair_free(key);
        self.handle = null;
    }

    pub fn publicKey(self: *const SigningKeyPair) Error!SigningPublicKey {
        const key = self.handle orelse return error.ClosedKey;
        var output: SigningPublicKey = undefined;
        try status(c.bp_mldsa65_public_key(key, &output, output.len));
        return output;
    }

    /// Signs a message of at most 64 MiB with pure ML-DSA-65 and empty context.
    pub fn sign(self: *const SigningKeyPair, message: []const u8) Error!Signature {
        const key = self.handle orelse return error.ClosedKey;
        var signature: Signature = undefined;
        try status(c.bp_mldsa65_sign(key, message.ptr, message.len, &signature, signature.len));
        return signature;
    }
};

/// Verifies a pure, empty-context signature with the supplied raw FIPS 204 key.
pub fn verify(public: *const SigningPublicKey, message: []const u8, signature: *const Signature) Error!void {
    try requireAbi();
    try status(c.bp_mldsa65_verify(public, public.len, message.ptr, message.len, signature, signature.len));
}
