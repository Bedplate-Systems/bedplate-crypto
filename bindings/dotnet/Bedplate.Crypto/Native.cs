using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace Bedplate.Crypto;

internal sealed class KemHandle : SafeHandleZeroOrMinusOneIsInvalid
{
    internal KemHandle() : base(ownsHandle: true) { }
    protected override bool ReleaseHandle() { Native.KemFree(handle); return true; }
}

internal sealed class SignHandle : SafeHandleZeroOrMinusOneIsInvalid
{
    internal SignHandle() : base(ownsHandle: true) { }
    protected override bool ReleaseHandle() { Native.SignFree(handle); return true; }
}

internal static unsafe class Native
{
    private const string Library = "bedplate_crypto_ffi";

    internal static void RequireVersion()
    {
        if (AbiVersion() != 1)
            throw new NotSupportedException("Bedplate Crypto C ABI v1 is required.");
    }

    [DllImport(Library, EntryPoint = "bp_abi_version", CallingConvention = CallingConvention.Cdecl)]
    internal static extern uint AbiVersion();

    [DllImport(Library, EntryPoint = "bp_mlkem768_keypair_generate", CallingConvention = CallingConvention.Cdecl)]
    internal static extern CryptoStatus KemGenerate(out KemHandle handle);

    [DllImport(Library, EntryPoint = "bp_mlkem768_keypair_free", CallingConvention = CallingConvention.Cdecl)]
    internal static extern void KemFree(nint handle);

    [DllImport(Library, EntryPoint = "bp_mlkem768_public_key", CallingConvention = CallingConvention.Cdecl)]
    internal static extern CryptoStatus KemPublicKey(KemHandle key, byte* output, nuint len);

    [DllImport(Library, EntryPoint = "bp_mlkem768_encapsulate", CallingConvention = CallingConvention.Cdecl)]
    internal static extern CryptoStatus Encapsulate(byte* key, nuint keyLen, byte* ct, nuint ctLen, byte* ss, nuint ssLen);

    [DllImport(Library, EntryPoint = "bp_mlkem768_decapsulate", CallingConvention = CallingConvention.Cdecl)]
    internal static extern CryptoStatus Decapsulate(KemHandle key, byte* ct, nuint ctLen, byte* ss, nuint ssLen);

    [DllImport(Library, EntryPoint = "bp_mldsa65_keypair_generate", CallingConvention = CallingConvention.Cdecl)]
    internal static extern CryptoStatus SignGenerate(out SignHandle handle);

    [DllImport(Library, EntryPoint = "bp_mldsa65_keypair_free", CallingConvention = CallingConvention.Cdecl)]
    internal static extern void SignFree(nint handle);

    [DllImport(Library, EntryPoint = "bp_mldsa65_public_key", CallingConvention = CallingConvention.Cdecl)]
    internal static extern CryptoStatus SignPublicKey(SignHandle key, byte* output, nuint len);

    [DllImport(Library, EntryPoint = "bp_mldsa65_sign", CallingConvention = CallingConvention.Cdecl)]
    internal static extern CryptoStatus Sign(SignHandle key, byte* message, nuint msgLen, byte* sig, nuint sigLen);

    [DllImport(Library, EntryPoint = "bp_mldsa65_verify", CallingConvention = CallingConvention.Cdecl)]
    internal static extern CryptoStatus Verify(byte* key, nuint keyLen, byte* message, nuint msgLen, byte* sig, nuint sigLen);
}
