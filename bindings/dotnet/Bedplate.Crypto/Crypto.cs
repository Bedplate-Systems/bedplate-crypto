using System.Security.Cryptography;

namespace Bedplate.Crypto;

/// <summary>Stable C ABI operation codes.</summary>
public enum CryptoStatus : uint
{
    Success = 0, InvalidArgument = 1, InvalidKey = 2,
    AuthenticationFailed = 3, ProviderFailure = 4, NativePanic = 5
}

/// <summary>A native operation failed. The status contains its error code.</summary>
public sealed class BedplateCryptoException : CryptographicException
{
    public CryptoStatus Status { get; }

    internal BedplateCryptoException(CryptoStatus status) : base($"Bedplate Crypto error: {status}.") =>
        Status = status;

    internal static void Check(CryptoStatus status)
    {
        if (status != CryptoStatus.Success)
            throw new BedplateCryptoException(status);
    }
}

/// <summary>A wiping buffer. Dispose it once processing ends.</summary>
public sealed class SharedSecret : IDisposable
{
    private readonly object gate = new();
    private byte[]? bytes;

    internal SharedSecret(byte[] value) => bytes = value;

    /// <summary>Copies the secret. The caller must wipe the returned copy.</summary>
    public byte[] Export()
    {
        lock (gate)
        {
            ObjectDisposedException.ThrowIf(bytes is null, this);
            return (byte[])bytes.Clone();
        }
    }

    /// <summary>Wipes the SDK-owned byte buffer. Repeated disposal is safe.</summary>
    public void Dispose()
    {
        Wipe();
        GC.SuppressFinalize(this);
    }

    ~SharedSecret() => Wipe();

    private void Wipe()
    {
        lock (gate)
        {
            if (bytes is null) return;
            CryptographicOperations.ZeroMemory(bytes);
            bytes = null;
        }
    }
}

/// <summary>FIPS 203 ML-KEM-768 key encapsulation.</summary>
public static class MlKem768
{
    public const int PublicKeySize = 1184;
    public const int CiphertextSize = 1088;
    public const int SharedSecretSize = 32;

    /// <summary>Generates an opaque native key pair.</summary>
    public static KemKeyPair GenerateKeyPair()
    {
        Native.RequireVersion();
        BedplateCryptoException.Check(Native.KemGenerate(out var key));
        return new KemKeyPair(key);
    }

    /// <summary>Encapsulates a fresh secret to a raw, validated FIPS 203 public key.</summary>
    public static unsafe (byte[] Ciphertext, SharedSecret Secret) Encapsulate(ReadOnlySpan<byte> publicKey)
    {
        Native.RequireVersion();
        var ciphertext = new byte[CiphertextSize];
        var secret = new byte[SharedSecretSize];
        try
        {
            fixed (byte* key = publicKey, ct = ciphertext, ss = secret)
                BedplateCryptoException.Check(Native.Encapsulate(
                    key, (nuint)publicKey.Length, ct, CiphertextSize, ss, SharedSecretSize));
            return (ciphertext, new SharedSecret(secret));
        }
        catch
        {
            CryptographicOperations.ZeroMemory(secret);
            throw;
        }
    }
}

/// <summary>A disposable, opaque ML-KEM-768 private key.</summary>
public sealed class KemKeyPair : IDisposable
{
    private readonly KemHandle key;
    internal KemKeyPair(KemHandle key) => this.key = key;

    /// <summary>Exports the raw FIPS 203 public key.</summary>
    public unsafe byte[] ExportPublicKey()
    {
        var result = new byte[MlKem768.PublicKeySize];
        fixed (byte* output = result)
            BedplateCryptoException.Check(Native.KemPublicKey(key, output, MlKem768.PublicKeySize));
        return result;
    }

    /// <summary>Recovers the shared secret. Use protocol-level key confirmation with implicit rejection.</summary>
    public unsafe SharedSecret Decapsulate(ReadOnlySpan<byte> ciphertext)
    {
        var secret = new byte[MlKem768.SharedSecretSize];
        try
        {
            fixed (byte* ct = ciphertext, ss = secret)
                BedplateCryptoException.Check(Native.Decapsulate(
                    key, ct, (nuint)ciphertext.Length, ss, MlKem768.SharedSecretSize));
            return new SharedSecret(secret);
        }
        catch
        {
            CryptographicOperations.ZeroMemory(secret);
            throw;
        }
    }

    /// <summary>Releases the native key. Repeated disposal is safe.</summary>
    public void Dispose() => key.Dispose();
}

/// <summary>Pure FIPS 204 ML-DSA-65 signatures with an empty context string.</summary>
public static class MlDsa65
{
    public const int PublicKeySize = 1952;
    public const int SignatureSize = 3309;

    /// <summary>Generates an opaque native signing key pair.</summary>
    public static SigningKeyPair GenerateKeyPair()
    {
        Native.RequireVersion();
        BedplateCryptoException.Check(Native.SignGenerate(out var key));
        return new SigningKeyPair(key);
    }

    /// <summary>Verifies a signature. Malformed input and provider failures raise an exception.</summary>
    public static unsafe bool Verify(ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> message, ReadOnlySpan<byte> signature)
    {
        Native.RequireVersion();
        fixed (byte* pk = publicKey, data = message, sig = signature)
        {
            var status = Native.Verify(pk, (nuint)publicKey.Length, data, (nuint)message.Length,
                sig, (nuint)signature.Length);
            if (status == CryptoStatus.AuthenticationFailed) return false;
            BedplateCryptoException.Check(status);
            return true;
        }
    }
}

/// <summary>A disposable, opaque ML-DSA-65 signing key.</summary>
public sealed class SigningKeyPair : IDisposable
{
    private readonly SignHandle key;
    internal SigningKeyPair(SignHandle key) => this.key = key;

    /// <summary>Exports the raw FIPS 204 public key.</summary>
    public unsafe byte[] ExportPublicKey()
    {
        var result = new byte[MlDsa65.PublicKeySize];
        fixed (byte* output = result)
            BedplateCryptoException.Check(Native.SignPublicKey(key, output, MlDsa65.PublicKeySize));
        return result;
    }

    /// <summary>Signs a message of at most 64 MiB with pure ML-DSA and empty context.</summary>
    public unsafe byte[] Sign(ReadOnlySpan<byte> message)
    {
        var signature = new byte[MlDsa65.SignatureSize];
        fixed (byte* data = message, output = signature)
            BedplateCryptoException.Check(Native.Sign(key, data, (nuint)message.Length, output, MlDsa65.SignatureSize));
        return signature;
    }

    /// <summary>Releases the native signing key. Repeated disposal is safe.</summary>
    public void Dispose() => key.Dispose();
}
